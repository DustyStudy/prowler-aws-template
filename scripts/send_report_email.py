"""Email a Prowler run summary with each account's HTML report attached, via Amazon SES.

Usage: send_report_email.py <reports_dir>
  <reports_dir> holds one sub-directory per account (downloaded artifacts), each with
  prowler-<account>.ocsf.json and prowler-<account>.html.

Env: REPORT_EMAIL, REPORT_FROM_EMAIL (optional, defaults to REPORT_EMAIL), ACCOUNTS (JSON list), ACCOUNT_NAMES (JSON object id -> name),
     SCAN_RESULT (optional), RUN_DATE, RUN_URL, REPORTS_BUCKET,
     TRIAGE_FILE (optional, defaults to triage/triage.json),
     TRIAGE_RESULT (optional, the triage job's result). The "new since the last scan" section is left out when the
     file is missing and TRIAGE_RESULT is not set; a missing file with TRIAGE_RESULT set, or a file that cannot be
     read, gives a red line in its place and " (triage missing)" in the subject.
"""

import base64
import html
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from email.message import EmailMessage
from pathlib import Path

SEVERITIES = ["Critical", "High", "Medium", "Low"]
SEV_COLORS = {"Critical": "#7a1c1c", "High": "#c0392b", "Medium": "#d68910", "Low": "#5d6d7e"}
SES_MAX_BYTES = 40_000_000  # SES v2 limit for the whole raw message, after base64
EXPOSURE_LEVELS = ["Hygiene", "Weakens defence", "Direct exposure"]  # Jev score 0-2, see triage_findings.py
MAX_NEW_CHECKS = 10
RISKY_REASONS = {  # reason codes from triage_findings.risky(): text patterns, not a review of the fix
    "destructive": "deletes or detaches something",
    "opens_access": "may open access",
    "restores_key": "brings back a key or secret that was disabled or set to be deleted",
    "overwrites_policy": "replaces a whole policy",
    "stops_logging": "stops or reduces logging or monitoring",
}


def summarize(ocsf_path: Path) -> dict:
    findings = json.loads(ocsf_path.read_text(encoding="utf-8"))
    failed = [f for f in findings if f.get("status_code") == "FAIL"]
    active = [f for f in failed if f.get("status") != "Suppressed"]
    by_sev = Counter(f.get("severity") for f in active)
    top = Counter(
        (f.get("severity"), (f.get("metadata") or {}).get("event_code", "unknown"))
        for f in active
        if f.get("severity") in ("Critical", "High")
    )
    return {
        "checks": len(findings),
        "passed": sum(1 for f in findings if f.get("status_code") == "PASS"),
        "muted": len(failed) - len(active),
        "by_sev": by_sev,
        "top": top,
    }


def triage_section(path: Path, names: dict) -> str:
    """HTML for the findings that are new since the last scan, from triage_findings.py's triage.json."""
    if not path.is_file():
        return ""
    triage = json.loads(path.read_text(encoding="utf-8"))
    groups = triage["groups"]
    title = "<h3 style='margin-top:24px'>New since the last scan</h3>"
    skipped = triage.get("skipped") or 0  # files written before this field existed have none
    unread = f" {int(skipped)} unreadable report files or findings were left out; see the run log." if skipped else ""
    if not groups:
        return title + f"<p>No new findings.{unread}</p>"

    items = []
    for g in groups[:MAX_NEW_CHECKS]:
        level = EXPOSURE_LEVELS[min(2, max(0, round(g["exposure"])))] if g["exposure"] is not None else g["severity"]
        accounts = ", ".join(names.get(a) or a for a in g["accounts"])
        paid = " &middot; <i>fix likely needs a paid service</i>" if (g["paid"] or 0) > 0.7 else ""
        advice = g.get("claude")
        # Files written before the declined, unanswered and risky fields existed render as they did.
        reasons = [RISKY_REASONS[code] for code in (advice or {}).get("risky") or [] if code in RISKY_REASONS]
        warning = (
            f"<div style='margin-top:4px;padding:6px;border:2px solid #c0392b;color:#c0392b'><b>Warning:</b> "
            f"this fix {' and '.join(reasons)}. It may break access or destroy data or evidence. "
            f"Review it before running.</div>"
            if reasons
            else ""
        )
        advice_html = (
            f"<br><b>{html.escape(advice['verdict'].replace('_', ' '))}:</b> {html.escape(advice['reason'])}{warning}"
            f"<pre style='background:#f4f4f4;padding:6px;white-space:pre-wrap'>{html.escape(advice['fix'])}</pre>"
            if advice
            else "<br><i>Claude declined to advise on this finding. Its text may contain instructions, "
            "so read it in the report.</i>"
            if g.get("declined")
            else "<br><i>Claude gave no advice on this finding.</i>"
            if g.get("unanswered")
            else ""
        )
        items.append(
            f"<li><b>{html.escape(str(level))}</b> {html.escape(g['check'])} &times;{g['count']} "
            f"<span style='color:#999'>({html.escape(accounts)})</span>{paid}{advice_html}</li>"
        )
    more = len(groups) - len(items)
    intro = f"{sum(g['count'] for g in groups)} new failed findings in {len(groups)} checks. " + (
        "Ranked by Jev (TypeSafe), an automated classifier; treat the order as a hint."
        if triage["ranked"]
        else "Listed by Prowler severity."
    )
    unranked = sum(g["exposure"] is None for g in groups)
    if triage["ranked"] and unranked:
        intro += f" Jev could not rank {unranked} of the checks; they are listed last, by Prowler severity."
    if triage.get("advised"):
        intro += " Verdicts and fixes are from Claude, given masked findings; check a fix before running it."
    if not triage["baseline"]:
        intro += " There was no earlier scan to compare with, so every finding counts as new."
    intro += unread
    return (
        f"{title}<p>{intro}</p><ol style='margin:0'>{''.join(items)}</ol>"
        + (f"<p style='color:#999'>and {more} more checks.</p>" if more else "")
    )


def main() -> None:
    reports_dir = Path(sys.argv[1])
    to_addr = os.environ["REPORT_EMAIL"]
    from_addr = os.environ.get("REPORT_FROM_EMAIL") or to_addr
    accounts = json.loads(os.environ["ACCOUNTS"])
    names = json.loads(os.environ.get("ACCOUNT_NAMES") or "{}")
    run_date = os.environ["RUN_DATE"]
    run_url = os.environ["RUN_URL"]
    bucket = os.environ["REPORTS_BUCKET"]
    scan_result = os.environ.get("SCAN_RESULT") or ""  # unset in a manual or local run

    rows, details, attachments, totals = [], [], [], Counter()
    for acct in accounts:
        label = f"{names.get(acct, '')} ({acct})".strip()
        # download-artifact (v5+) unpacks a lone matching artifact straight
        # into reports/ instead of reports/prowler-<acct>/, so a
        # single-account run has no per-account folder.
        acct_dir = reports_dir / f"prowler-{acct}"
        if not acct_dir.is_dir():
            acct_dir = reports_dir
        ocsf = acct_dir / f"prowler-{acct}.ocsf.json"
        report = acct_dir / f"prowler-{acct}.html"

        try:
            s = summarize(ocsf)
        except (OSError, ValueError, TypeError, AttributeError):
            # Missing, or truncated by a killed scan: report it, keep emailing the other accounts.
            rows.append(
                f"<tr><td>{html.escape(label)}</td>"
                f"<td colspan='6' style='color:#c0392b'>Scan failed: no report. See the run log.</td></tr>"
            )
            continue
        totals.update(s["by_sev"])
        cells = "".join(
            f"<td style='text-align:right;{'font-weight:bold;color:' + SEV_COLORS[sev] if s['by_sev'][sev] else 'color:#999'}'>"
            f"{s['by_sev'][sev]}</td>"
            for sev in SEVERITIES
        )
        rows.append(
            f"<tr><td>{html.escape(label)}</td>{cells}"
            f"<td style='text-align:right;color:#999'>{s['muted']}</td>"
            f"<td style='text-align:right;color:#999'>{s['passed']}/{s['checks']}</td></tr>"
        )
        if s["top"]:
            items = "".join(
                f"<li><b style='color:{SEV_COLORS[sev]}'>{sev}</b> {html.escape(code)} &times;{n}</li>"
                for (sev, code), n in sorted(s["top"].items(), key=lambda kv: (SEVERITIES.index(kv[0][0]), -kv[1]))
            )
            details.append(f"<h4 style='margin:16px 0 4px'>{html.escape(label)}</h4><ul style='margin:0'>{items}</ul>")
        if report.exists():
            safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in names.get(acct, "account"))
            attachments.append((f"prowler-{safe_name}-{acct}-{run_date}.html", report.read_bytes()))

    triage_result = os.environ.get("TRIAGE_RESULT") or ""  # unset in a manual or local run
    try:
        new_findings = triage_section(Path(os.environ.get("TRIAGE_FILE") or "triage/triage.json"), names)
        triage_missing = not new_findings and bool(triage_result)  # the job ran and left no file
    except Exception as err:  # a bad triage file must not stop the email
        print(f"Skipping the new-findings section: {err}", file=sys.stderr)
        triage_missing = True
    if triage_missing:  # say so: a missing section must not read as "nothing new"
        ended = f" (the triage job ended with {html.escape(triage_result)})" if triage_result else ""
        new_findings = (
            "<h3 style='margin-top:24px'>New since the last scan</h3><p style='color:#c0392b'>This section is "
            f"missing: no triage result could be read{ended}. New findings are still in the reports; see the run log.</p>"
        )

    header = "".join(f"<th style='text-align:right'>{s}</th>" for s in SEVERITIES)
    body = f"""<html><body style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#222">
<p>Prowler scan for <b>{run_date}</b> ({html.escape(scan_result or 'scan result not given')}).
Counts are failed findings, excluding muted ones.</p>
<table cellpadding="6" style="border-collapse:collapse;border:1px solid #ddd">
<tr style="background:#f4f4f4"><th style="text-align:left">Account</th>{header}
<th style="text-align:right">Muted</th><th style="text-align:right">Passed</th></tr>
{''.join(rows)}
</table>
{new_findings}
{'<h3 style="margin-top:24px">Critical and high findings</h3>' + ''.join(details) if details else '<p>No critical or high findings.</p>'}
<p style="margin-top:24px">The full HTML report for each account is attached. The CSV, OCSF and compliance files are in
<code>s3://{bucket}/reports/{run_date}/</code>.<br>
Run log: <a href="{run_url}">{run_url}</a></p>
</body></html>"""

    crit_high = totals["Critical"] + totals["High"]
    subject = f"Prowler {run_date}: {totals['Critical']} critical, {totals['High']} high across {len(accounts)} accounts"
    if scan_result not in ("success", ""):
        subject += f" ({scan_result})"
    if triage_missing:
        subject += " (triage missing)"

    def build(kept):
        html_body = body
        if len(kept) < len(attachments):
            html_body = body.replace("</body>", f"<p><i>{len(attachments) - len(kept)} report(s) were too large to attach; get them from S3.</i></p></body>")
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"Prowler <{from_addr}>"
        msg["To"] = to_addr
        msg.set_content(f"Prowler scan {run_date}: {crit_high} critical/high findings. View this email as HTML, or see {run_url}")
        msg.add_alternative(html_body, subtype="html")
        for name, data in kept:
            msg.add_attachment(data, maintype="text", subtype="html", filename=name)
        return msg

    # Measure the whole serialized message (body + base64 attachments) and drop the
    # largest attachment until it fits SES. shortcut: a body alone over the limit
    # (thousands of accounts) still fails the send; trim the details list if that happens.
    kept = sorted(attachments, key=lambda a: len(a[1]))
    msg = build(kept)
    while kept and len(msg.as_bytes()) > SES_MAX_BYTES:
        kept.pop()
        msg = build(kept)
    size = sum(len(data) for _, data in kept)

    if os.environ.get("DRY_RUN"):
        Path(os.environ["DRY_RUN"]).write_bytes(msg.as_bytes())
        print(f"DRY_RUN: wrote {os.environ['DRY_RUN']}: {msg['Subject']} ({len(kept)} attachments, {size // 1024} KB)")
        return

    content = {"Raw": {"Data": base64.b64encode(msg.as_bytes()).decode()}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(content, f)
    subprocess.run(
        ["aws", "sesv2", "send-email", "--from-email-address", from_addr,
         "--destination", json.dumps({"ToAddresses": [to_addr]}),
         "--content", f"file://{f.name}"],
        check=True,
    )
    print(f"Sent to {to_addr}: {msg['Subject']} ({len(kept)} attachments, {size // 1024} KB)")


if __name__ == "__main__":
    main()
