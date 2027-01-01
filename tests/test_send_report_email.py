"""Tests for scripts/send_report_email.py. DRY_RUN writes the email to a file
instead of calling SES, so nothing here touches AWS."""

import email
import importlib.util
import json
import pathlib
import sys

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "send_report_email.py"
spec = importlib.util.spec_from_file_location("send_report_email", SCRIPT)
sre = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sre)


def _finding(status_code, severity="High", code="s3_bucket_public", status="New"):
    return {"status_code": status_code, "severity": severity, "status": status, "metadata": {"event_code": code}}


def _write_account(reports_dir, account, findings, html="<html>report</html>", flat=False):
    # flat=True mimics download-artifact v5+, which unpacks a lone artifact
    # straight into the download path with no per-account folder.
    acct_dir = reports_dir if flat else reports_dir / f"prowler-{account}"
    acct_dir.mkdir(parents=True, exist_ok=True)
    (acct_dir / f"prowler-{account}.ocsf.json").write_text(json.dumps(findings), encoding="utf-8")
    if html is not None:
        (acct_dir / f"prowler-{account}.html").write_text(html, encoding="utf-8")


def test_summarize_counts_failed_findings_and_excludes_muted(tmp_path):
    path = tmp_path / "f.json"
    path.write_text(
        json.dumps(
            [
                _finding("FAIL", "Critical", "iam_root_mfa"),
                _finding("FAIL", "High", "s3_bucket_public"),
                _finding("FAIL", "High", "s3_bucket_public"),
                _finding("FAIL", "High", "ec2_open_ssh", status="Suppressed"),
                _finding("FAIL", "Low", "tags_missing"),
                _finding("PASS", "High"),
            ]
        ),
        encoding="utf-8",
    )

    s = sre.summarize(path)

    assert s["checks"] == 6
    assert s["passed"] == 1
    assert s["muted"] == 1
    assert s["by_sev"] == {"Critical": 1, "High": 2, "Low": 1}
    assert s["top"] == {("Critical", "iam_root_mfa"): 1, ("High", "s3_bucket_public"): 2}


@pytest.fixture
def run_script(tmp_path, monkeypatch):
    def _run(accounts, names=None, scan_result="success"):
        out = tmp_path / "email.eml"
        monkeypatch.setenv("REPORT_EMAIL", "security@example.com")
        monkeypatch.setenv("ACCOUNTS", json.dumps(accounts))
        monkeypatch.setenv("ACCOUNT_NAMES", json.dumps(names or {}))
        if scan_result is None:
            monkeypatch.delenv("SCAN_RESULT", raising=False)
        else:
            monkeypatch.setenv("SCAN_RESULT", scan_result)
        monkeypatch.setenv("RUN_DATE", "2026-09-27")
        monkeypatch.setenv("RUN_URL", "https://github.com/example/prowler-aws/actions/runs/1")
        monkeypatch.setenv("REPORTS_BUCKET", "prowler-reports-111111111111")
        monkeypatch.setenv("DRY_RUN", str(out))
        monkeypatch.setattr(sys, "argv", ["send_report_email.py", str(tmp_path / "reports")])
        sre.main()
        return email.message_from_bytes(out.read_bytes())

    return _run


def _html_body(msg):
    return next(p for p in msg.walk() if p.get_content_type() == "text/html" and not p.get_filename()).get_payload(decode=True).decode()


def test_email_totals_subject_and_attachments(tmp_path, run_script):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "Critical"), _finding("FAIL", "High")])
    _write_account(reports, "222222222222", [_finding("FAIL", "High"), _finding("PASS")])

    msg = run_script(["111111111111", "222222222222"], names={"111111111111": "prod", "222222222222": "dev"})

    assert msg["Subject"] == "Prowler 2026-09-27: 1 critical, 2 high across 2 accounts"
    attachments = sorted(p.get_filename() for p in msg.walk() if p.get_filename())
    assert attachments == ["prowler-dev-222222222222-2026-09-27.html", "prowler-prod-111111111111-2026-09-27.html"]


def test_single_account_run_finds_flat_reports(tmp_path, run_script):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")], flat=True)

    msg = run_script(["111111111111"], {"111111111111": "dev"})

    assert "Scan failed" not in _html_body(msg)
    assert [p.get_filename() for p in msg.walk() if p.get_filename()] == ["prowler-dev-111111111111-2026-09-27.html"]


def test_email_goes_out_without_a_scan_result(tmp_path, run_script):
    _write_account(tmp_path / "reports", "111111111111", [_finding("FAIL", "High")])

    msg = run_script(["111111111111"], scan_result=None)

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 1 accounts"
    assert "scan result not given" in _html_body(msg)


def test_missing_report_is_called_out(tmp_path, run_script):
    (tmp_path / "reports").mkdir()

    msg = run_script(["333333333333"], scan_result="failure")

    assert msg["Subject"].endswith("(failure)")
    assert "Scan failed: no report" in _html_body(msg)


def test_account_names_are_html_escaped(tmp_path, run_script):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])

    msg = run_script(["111111111111"], names={"111111111111": "<script>alert(1)</script>"})

    body = _html_body(msg)
    assert "<script>" not in body
    assert "&lt;script&gt;" in body


def test_new_findings_section_is_rendered_from_the_triage_file(tmp_path, run_script, monkeypatch):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    triage = tmp_path / "triage.json"
    triage.write_text(
        json.dumps(
            {
                "baseline": True,
                "ranked": True,
                "groups": [
                    {"check": "s3_<b>public", "severity": "Low", "count": 3, "accounts": ["111111111111"], "exposure": 1.96, "paid": 0.9},
                    {"check": "tags_missing", "severity": "Low", "count": 1, "accounts": ["999999999999"], "exposure": None, "paid": None},
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("TRIAGE_FILE", str(triage))

    body = _html_body(run_script(["111111111111"], names={"111111111111": "dev"}))

    assert "4 new failed findings in 2 checks. Ranked by Jev" in body
    assert "as a hint. Jev could not rank 1 of the checks; they are listed last, by Prowler severity." in body
    assert "<b>Direct exposure</b> s3_&lt;b&gt;public &times;3" in body
    assert "(dev)</span> &middot; <i>fix likely needs a paid service</i>" in body
    assert "<b>Low</b> tags_missing &times;1" in body
    assert "no earlier scan" not in body


def test_claude_advice_is_rendered_escaped(tmp_path, run_script, monkeypatch):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    triage = tmp_path / "triage.json"
    advice = {"verdict": "fix_now", "reason": "Public <img src=x> bucket.", "fix": "aws s3api put-public-access-block --bucket <resource>"}
    triage.write_text(
        json.dumps(
            {
                "baseline": True,
                "ranked": True,
                "advised": True,
                "groups": [{"check": "s3_public", "severity": "High", "count": 1, "accounts": ["111111111111"], "exposure": 2, "paid": 0, "claude": advice}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("TRIAGE_FILE", str(triage))

    body = _html_body(run_script(["111111111111"]))

    assert "Verdicts and fixes are from Claude" in body
    assert "<b>fix now:</b> Public &lt;img src=x&gt; bucket." in body
    assert "--bucket &lt;resource&gt;</pre>" in body
    assert "<img" not in body


def _triage_body(tmp_path, run_script, monkeypatch, groups):
    _write_account(tmp_path / "reports", "111111111111", [_finding("FAIL", "High")])
    triage = tmp_path / "triage.json"
    base = {"severity": "High", "count": 1, "accounts": ["111111111111"], "exposure": 2, "paid": 0}
    triage.write_text(
        json.dumps({"baseline": True, "ranked": True, "advised": True, "groups": [{**base, **g} for g in groups]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("TRIAGE_FILE", str(triage))
    return _html_body(run_script(["111111111111"]))


def test_the_intro_mentions_unranked_checks_only_when_some_were_ranked(tmp_path, run_script, monkeypatch):
    assert "could not rank" not in _triage_body(tmp_path, run_script, monkeypatch, [{"check": "a"}, {"check": "b"}])
    group = {"check": "a", "severity": "High", "count": 1, "accounts": ["111111111111"], "exposure": None, "paid": None}
    (tmp_path / "triage.json").write_text(
        json.dumps({"baseline": True, "ranked": False, "groups": [group]}), encoding="utf-8")
    body = _html_body(run_script(["111111111111"]))
    assert "Listed by Prowler severity." in body and "could not rank" not in body


def test_risky_fixes_get_a_warning_above_the_fix(tmp_path, run_script, monkeypatch):
    def advice(fix, risky):
        return {"verdict": "fix_now", "reason": "Because <b>.", "fix": fix, "risky": risky}

    body = _triage_body(tmp_path, run_script, monkeypatch, [
        {"check": "one", "claude": advice("aws s3api delete-bucket-policy --bucket <resource>", ["destructive"])},
        {"check": "two", "claude": advice("aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0", ["opens_access"])},
        {"check": "three", "claude": advice("rm -rf <x> 0.0.0.0/0", ["destructive", "opens_access", "<script>"])},
        {"check": "four", "claude": advice("aws kms enable-key-rotation --key-id <resource>", [])},
        {"check": "five", "claude": advice("aws kms cancel-key-deletion --key-id <resource>", ["restores_key"])},
        {"check": "six", "claude": advice("aws cloudtrail delete-trail --name <resource> && aws s3api "
                                          "put-bucket-policy --bucket <resource> --policy file://p.json",
                                          ["destructive", "overwrites_policy", "stops_logging"])},
    ])

    tail = "It may break access or destroy data or evidence. Review it before running.</div><pre"
    assert f"<b>Warning:</b> this fix deletes or detaches something. {tail}" in body
    assert f"<b>Warning:</b> this fix may open access. {tail}" in body
    assert f"<b>Warning:</b> this fix deletes or detaches something and may open access. {tail}" in body
    assert (f"<b>Warning:</b> this fix brings back a key or secret that was disabled or set to be deleted. {tail}"
            in body)
    assert (f"<b>Warning:</b> this fix deletes or detaches something and replaces a whole policy and "
            f"stops or reduces logging or monitoring. {tail}") in body
    assert body.count("<b>Warning:</b>") == 5
    assert body.index("<b>Warning:</b>") < body.index("delete-bucket-policy")  # above the fix it warns about
    assert "<script>" not in body and "<x>" not in body and "Because &lt;b&gt;." in body
    assert "declined" not in body


def test_a_finding_claude_declined_says_so_and_the_others_are_unchanged(tmp_path, run_script, monkeypatch):
    advice = {"verdict": "schedule", "reason": "Because.", "fix": "aws example <resource>", "risky": []}
    body = _triage_body(tmp_path, run_script, monkeypatch, [
        {"check": "rescued", "declined": False, "claude": advice},
        {"check": "poisoned", "declined": True, "claude": None},
        {"check": "errored", "declined": False, "claude": None},
        {"check": "left_out", "declined": False, "unanswered": True, "claude": None},
    ])

    line = ("<br><i>Claude declined to advise on this finding. Its text may contain instructions, "
            "so read it in the report.</i></li>")
    assert body.count("Claude declined") == 1 and f"(111111111111)</span>{line}" in body
    assert body.index("poisoned") < body.index("Claude declined") < body.index("errored")
    assert "<b>schedule:</b> Because.<pre" in body and "Warning" not in body
    assert "errored &times;1 <span style='color:#999'>(111111111111)</span></li>" in body
    assert body.count("Claude gave no advice") == 1
    assert ("left_out &times;1 <span style='color:#999'>(111111111111)</span>"
            "<br><i>Claude gave no advice on this finding.</i></li>") in body


def test_triage_file_from_before_declined_and_risky_still_renders(tmp_path, run_script, monkeypatch):
    advice = {"verdict": "fix_now", "reason": "Public.", "fix": "aws s3api delete-bucket-policy --bucket <resource>"}
    body = _triage_body(tmp_path, run_script, monkeypatch, [
        {"check": "old_advised", "claude": advice}, {"check": "old_none", "claude": None}, {"check": "older"}])

    assert "<b>fix now:</b> Public.<pre" in body and "older &times;1" in body
    assert "Warning" not in body and "declined" not in body and "no advice" not in body


def test_email_has_no_new_findings_section_without_a_triage_file(tmp_path, run_script, monkeypatch):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    monkeypatch.setenv("TRIAGE_FILE", str(tmp_path / "missing.json"))
    monkeypatch.delenv("TRIAGE_RESULT", raising=False)  # a manual or local run

    msg = run_script(["111111111111"])

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 1 accounts"
    assert "New since the last scan" not in _html_body(msg)


MISSING = ("<h3 style='margin-top:24px'>New since the last scan</h3><p style='color:#c0392b'>This section is missing: "
           "no triage result could be read{}. New findings are still in the reports; see the run log.</p>")


@pytest.mark.parametrize("result", ["cancelled", "failure", "success", "<b>x"])
def test_a_missing_triage_file_is_called_out_when_the_triage_job_ran(tmp_path, run_script, monkeypatch, result):
    _write_account(tmp_path / "reports", "111111111111", [_finding("FAIL", "High")])
    monkeypatch.setenv("TRIAGE_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setenv("TRIAGE_RESULT", result)

    msg = run_script(["111111111111"])

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 1 accounts (triage missing)"
    escaped = result.replace("<", "&lt;").replace(">", "&gt;")
    assert MISSING.format(f" (the triage job ended with {escaped})") in _html_body(msg)


def test_malformed_triage_file_does_not_stop_the_email(tmp_path, run_script, monkeypatch):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    triage = tmp_path / "triage.json"
    triage.write_text('{"baseline": true, "ranked": true, "groups": [{"check": "x", "exposure": "high"}]}', encoding="utf-8")
    monkeypatch.setenv("TRIAGE_FILE", str(triage))
    monkeypatch.delenv("TRIAGE_RESULT", raising=False)

    msg = run_script(["111111111111"])

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 1 accounts (triage missing)"
    assert MISSING.format("") in _html_body(msg)  # called out also when the job's result is not known
    assert "<li><b>" not in _html_body(msg).split("New since the last scan")[1].split("<h")[0]

    monkeypatch.setenv("TRIAGE_RESULT", "success")
    assert MISSING.format(" (the triage job ended with success)") in _html_body(run_script(["111111111111"]))


def test_oversized_reports_are_dropped_and_mentioned(tmp_path, run_script, monkeypatch):
    monkeypatch.setattr(sre, "SES_MAX_BYTES", 50_000)
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("PASS")], html="x" * 1_000)
    _write_account(reports, "222222222222", [_finding("PASS")], html="x" * 100_000)

    msg = run_script(["111111111111", "222222222222"])

    assert [p.get_filename() for p in msg.walk() if p.get_filename()] == ["prowler-account-111111111111-2026-09-27.html"]
    assert "1 report(s) were too large to attach" in _html_body(msg)
    assert len(msg.as_bytes()) <= 50_000


def test_large_body_counts_toward_the_size_limit(tmp_path, run_script, monkeypatch):
    # Many critical/high findings make the HTML body itself large; the body must count.
    monkeypatch.setattr(sre, "SES_MAX_BYTES", 60_000)
    reports = tmp_path / "reports"
    findings = [_finding("FAIL", "High", f"check_{i:04d}") for i in range(800)]
    _write_account(reports, "111111111111", findings, html="x" * 20_000)

    msg = run_script(["111111111111"])

    assert len(msg.as_bytes()) <= 60_000
    assert "1 report(s) were too large to attach" in _html_body(msg)


def test_finding_without_metadata_is_counted(tmp_path, run_script):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [{"status_code": "FAIL", "severity": "High", "metadata": {}}])

    msg = run_script(["111111111111"])

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 1 accounts"
    assert "unknown" in _html_body(msg)


def test_truncated_report_is_called_out_and_others_still_sent(tmp_path, run_script):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    _write_account(reports, "222222222222", [])
    (reports / "prowler-222222222222" / "prowler-222222222222.ocsf.json").write_text('[{"status_code": "FA', encoding="utf-8")

    msg = run_script(["111111111111", "222222222222"])

    assert msg["Subject"] == "Prowler 2026-09-27: 0 critical, 1 high across 2 accounts"
    assert "Scan failed: no report" in _html_body(msg)



@pytest.mark.parametrize("groups", [[], [{"check": "a", "severity": "High", "count": 1, "accounts": ["111111111111"], "exposure": None, "paid": None}]])
def test_skipped_reports_or_findings_are_mentioned(tmp_path, run_script, monkeypatch, groups):
    reports = tmp_path / "reports"
    _write_account(reports, "111111111111", [_finding("FAIL", "High")])
    triage = tmp_path / "triage.json"
    triage.write_text(json.dumps({"baseline": True, "ranked": False, "groups": groups, "skipped": 3}), encoding="utf-8")
    monkeypatch.setenv("TRIAGE_FILE", str(triage))

    body = _html_body(run_script(["111111111111"]))

    assert "3 unreadable report files or findings were left out; see the run log." in body
