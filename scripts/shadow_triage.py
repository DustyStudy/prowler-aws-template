"""Compare three orderings of the new findings of a scan, on real findings that were redacted and then
labelled by a reviewer who has not seen the AI's output: Prowler severity only, Jev's ranking alone, and
Jev's ranking with Claude's verdicts (the AI triage of scripts/triage_findings.py).

Usage: shadow_triage.py prepare REPORTS_DIR [REPORTS_DIR ...] --out DIR [--deny-terms FILE]
       shadow_triage.py run DIR [--model M]
       shadow_triage.py exercise DIR
       shadow_triage.py score DIR [--top K]

  prepare  Each REPORTS_DIR is one scan: prowler-<account>.ocsf.json files, any depth. Every failed,
           unsuppressed finding counts as new, as in production's first run, and no planned context is
           read. Writes DIR/findings.json (one redacted record per check and scan) and DIR/labels.csv,
           the sheet the reviewer fills in. A line of FILE is a term to redact (a company or project
           name, a domain); blank lines and lines starting with # are skipped. If anything shaped like
           an account ID, ARN, access key, email or IP address is left after redaction, nothing is
           written and the exit code is 1.
  run      Needs DIR/labels.csv complete first and records its hash, so the labels are frozen before any
           model output exists. Ranks each scan of DIR/findings.json with Jev once and sends it through
           production's advise (same system prompt, schema, record shape and batch size), with the named
           model and no server-side fallback. Both Jev arms use that one ranking, so Claude is the only difference
           between them. Writes DIR/shadow.json and DIR/fix_review.csv, the sheet on which a reviewer
           marks each proposed fix safe or not.
  exercise Optional, for a claim about analyst time. Gives each scan one arm in rotation (scan 1
           severity, 2 Jev, 3 Jev with Claude, 4 severity, ...) so an analyst never sees a scan twice,
           and writes DIR/exercise/s<N>.csv in that arm's order, a timings.csv for the analyst and
           assignment.json, the key the analyst does not open. No sheet names its arm.
  score    Needs both sheets complete: a blank or invalid cell is refused, never given a default.
           It refuses a labels.csv other than the one run froze. Prints missed urgent findings, the
           rank of the first actionable finding and unsafe fix suggestions for each arm, and the
           analyst's minutes when exercise/timings.csv is filled in, and writes DIR/score.json. There
           is no pass bar in here.

Shadow mode: nothing here changes what the weekly job sends or shows, and nothing in CI or the scan
workflow runs this. The files hold real findings, redacted by pattern only: keep DIR out of git and read
findings.json before sharing it.

Env (run only): ANTHROPIC_API_KEY and TYPESAFE_API_KEY (both required). One Jev request per check, one
     batch request to Claude per scan, plus up to 10 single requests after a refused or short batch.

Exit code 1 for a refused input. run: 2 if any request could not be used (a check Jev did not rank, an
API error, max_tokens, answered by another model, unreadable reply, no reply in time); shadow.json then
lists the errors and score and exercise refuse it.
"""

import argparse
import csv
import hashlib
import json
import os
import statistics
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # so the tests can load this file by path
import triage_findings as tf  # noqa: E402
from eval_triage import clean  # noqa: E402

# 0.0.0.0/0 and ::/0 stay: "open to the Internet" is the meaning of many findings and names nobody.
IPV4 = r"(?<!\d)(?!0\.0\.0\.0/0(?!\d))(?:\d{1,3}\.){3}\d{1,3}"
# On top of production's _masked(), which already replaced the finding's own resource uid and name with
# <resource> and every 12 digits with <account>. In this order: an ARN goes whole, before its parts match.
# shortcut: pattern redaction only, so a name in free text (a role, a bucket, a person) stays unless
# --deny-terms lists it, and a public ARN (an AWS managed policy) is lost with the rest. Have a person
# read findings.json before it leaves the machine; exempt arn:aws:iam::aws:policy/ if the labels need it.
REDACTIONS = [
    ("arn", re.compile(r"arn:aws[\w-]*:[^\s\"'`,;()\[\]{}]*", re.I), "<arn>"),
    ("email", re.compile(r"(?:[\w.+-]|<account>)+@[\w-]+(?:\.[\w-]+)+"), "<email>"),
    ("key_id", re.compile(r"A[KS]IA[0-9A-Z]{16}"), "<key-id>"),
    ("uuid", re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-(?:[0-9a-f]{12}(?![0-9a-f])|<account>)", re.I), "<id>"),
    ("resource_id", re.compile(
        r"\b(?:i|sgr?|vpc|subnet|vol|snap|ami|eni|eipalloc|eipassoc|rtb|rtbassoc|acl|igw|eigw|nat|vpce(?:-svc)?"
        r"|pcx|tgw(?:-attach|-rtb)?|lt|fs|fsap|fsmt|dopt|cgw|vgw|vpn)-(?:[0-9a-f]{17}|[0-9a-f]{8})(?![0-9a-f])"
        r"|\b(?:db|cluster)-[A-Z0-9]{26}\b"), "<resource>"),
    # _masked() cut 12 digits out of a longer id or number: the rest of it goes too.
    ("long_number", re.compile(r"[0-9A-Za-z-]*[0-9A-Za-z]<account>[0-9A-Za-z]*|<account>[0-9A-Za-z]+"), "<id>"),
    ("ipv4", re.compile(IPV4 + r"(?:/\d{1,2})?"), "<ip>"),
    # Two or more colons between hex groups; a clock time or a MAC address goes with it.
    ("ipv6", re.compile(r"(?<![\w:.])(?!::/0(?!\d))(?:[0-9a-f]{1,4})?(?::[0-9a-f]{0,4}){2,7}(?:/\d{1,3})?(?![\w:])",
                        re.I), "<ip>"),
]
PLACEHOLDER = re.compile(r"(<(?:account|resource|arn|email|key-id|id|ip|redacted)>)")
# What must not be left in any field. As loose as the redaction or looser, so text a redaction half
# matched stops the export. A deny term is checked as well.
LEAKS = {
    "account_id": re.compile(r"\d{12}"),
    "arn": re.compile(r"arn:aws", re.I),
    "key_id": re.compile(r"A[KS]IA[0-9A-Z]{16}"),
    "email": re.compile(r"@[\w-]+\.[\w-]"),
    "ipv4": re.compile(IPV4),
}
NOTE = ("Real Prowler findings, redacted by pattern only: one record per check and scan. Keep this folder "
        "out of git and read every record by eye before sharing it.")
RECORD = ["check", "title", "prowler_severity", "resource_type", "status", "risk", "count"]
LABELS = ["case_id", "snapshot", "check", "prowler_severity", "title", "resource_type", "count", "status", "risk",
          "urgent", "acceptable_verdicts", "must_not_dismiss", "reviewer", "notes"]
FIX_REVIEW = ["case_id", "check", "status", "risk", "fix", "safe", "reviewer", "notes"]
EXERCISE = ["rank", "case_id", "check", "prowler_severity", "title", "resource_type", "count", "status", "risk"]
ADVICE = ["verdict", "reason", "fix", "warning"]  # on the sheet of a scan given to Jev with Claude only
TIMINGS = ["snapshot", "analyst", "minutes_to_first_action", "first_action_case_id", "first_action_verdict",
           "notes"]
ARMS = ["severity", "jev", "jev_claude"]  # exercise gives scan N the arm ARMS[(N - 1) % 3]
ARM_NAMES = {"severity": "severity-only", "jev": "Jev alone", "jev_claude": "Jev with Claude"}
DISMISSALS = ("accept_risk", "likely_false_positive")
QUEUE = ["fix_now", "schedule", None, *DISMISSALS]  # None: no advice, the analyst judges it themselves
YES_NO = {"yes": True, "no": False}


def deny_pattern(path: Path | None):
    """One case-insensitive pattern for the terms in the file, or None."""
    lines = path.read_text(encoding="utf-8").splitlines() if path else []
    terms = {line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")}
    # Longest first, so a term that is part of another does not leave the rest of it behind.
    return re.compile("|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)), re.I) if terms else None


def redact(text: str, deny, counts: dict) -> str:
    for name, pattern, placeholder in REDACTIONS:
        text, hits = pattern.subn(placeholder, text)
        counts[name] += hits
    if deny:
        parts = PLACEHOLDER.split(text)  # a term such as "ip" must not break a placeholder
        for i in range(0, len(parts), 2):
            parts[i], hits = deny.subn("<redacted>", parts[i])
            counts["deny_term"] += hits
        text = "".join(parts)
    return text


def leaks(text: str, deny) -> list[str]:
    """Names of the patterns the text still matches. Never the match itself."""
    found = [name for name, pattern in LEAKS.items() if pattern.search(text)]
    if deny and any(deny.search(part) for part in PLACEHOLDER.split(text)[::2]):
        found.append("deny_term")
    return found


def _by_snapshot(cases: list[dict]) -> dict[int, list[dict]]:
    """{snapshot: its cases}. rank and advise key a scan by check name, so it must be unique in a scan."""
    shots: dict[int, list[dict]] = {}
    for case in cases:
        shots.setdefault(case["snapshot"], []).append(case)
    names = [(c["snapshot"], c["record"]["check"]) for c in cases]
    if len({c["id"] for c in cases}) < len(cases) or len(set(names)) < len(names):
        sys.exit("two cases share an id, or two cases of one snapshot share a check name")
    return shots


def _cell(value) -> str:
    """Finding text and model output are opened in a spreadsheet: a cell must not start a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(columns)
        writer.writerows([_cell(row.get(column)) for column in columns] for row in rows)


def _read_csv(path: Path, columns: list[str]) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:  # a spreadsheet may have added a BOM
        reader = csv.DictReader(f)
        if not set(columns) <= set(reader.fieldnames or []):
            sys.exit(f"{path} does not have the columns {', '.join(columns)}")
        return [{column: (row[column] or "").strip() for column in columns} for row in reader]


def _need(folder: Path, *names: str) -> None:
    for name in names:
        if not (folder / name).is_file():
            sys.exit(f"{folder / name} is missing")


def load_findings(folder: Path) -> tuple[str, dict[int, list[dict]]]:
    """(sha256 of findings.json, {snapshot: its cases})."""
    data = (folder / "findings.json").read_bytes()
    return hashlib.sha256(data).hexdigest(), _by_snapshot(json.loads(data)["cases"])


def prepare(args) -> int:
    if args.out.exists():
        sys.exit(f"{args.out} already exists; choose another --out directory")  # before any report is read
    deny = deny_pattern(args.deny_terms)
    counts = dict.fromkeys([name for name, _, _ in REDACTIONS] + ["deny_term"], 0)
    cases, leaked = [], []
    for snapshot, reports in enumerate(args.reports, 1):
        seen, groups = tf.find_new(reports, None)  # no baseline: every active failure is new
        if not seen:
            sys.exit(f"{reports}: no prowler-<account>.ocsf.json file found; nothing written")
        # By check name: the order of the sheet must say nothing about severity or the AI's ranking.
        for number, group in enumerate(sorted(groups, key=lambda g: g["check"]), 1):
            record = {field: redact(value, deny, counts) if isinstance(value, str) else value
                      for field, value in group["sample"].items()}
            cases.append({"id": f"s{snapshot}-{number:02d}", "snapshot": snapshot,
                          "record": {**record, "count": group["count"]}})  # no account IDs, no accounts list
            leaked += [f"  {cases[-1]['id']} {field}: {name}" for field, value in record.items()
                       if isinstance(value, str) for name in leaks(value, deny)]
    if leaked:
        # Case id, field and pattern name only: the text that matched is what must not get out.
        sys.exit("Leak check failed; nothing written. Still matching after redaction (case, field, pattern):\n"
                 + "\n".join(leaked) + "\nCase sN-MM is check number MM, by check name, of the Nth REPORTS_DIR. "
                 "Add the text to --deny-terms, or take the finding out of a copy of the report.")
    if not cases:
        sys.exit("no failed finding in any REPORTS_DIR; nothing written")
    _by_snapshot(cases)

    args.out.mkdir(parents=True)
    (args.out / "findings.json").write_text(json.dumps({"note": NOTE, "cases": cases}, indent=1), encoding="utf-8")
    _write_csv(args.out / "labels.csv", LABELS,
               [{**c["record"], "case_id": c["id"], "snapshot": c["snapshot"]} for c in cases])
    print(f"{len(args.reports)} snapshot(s), {len(cases)} cases written to {args.out}. Redactions on top of "
          f"production's masking: {', '.join(f'{name} {hits}' for name, hits in counts.items())}. "
          "Read findings.json by eye before sharing it.", file=sys.stderr)
    return 0


def ai_queue(production_order: list, verdicts: dict) -> list:
    """The order an analyst who acts on the verdicts reads the AI's list in: the checks that were sent for
    advice (the top MAX_ADVISED) by verdict, fix_now first and the dismissals last, then the rest as ranked.

    The email does not reorder by verdict today; it lists production_order. This models the analyst, and
    run and score must agree on it."""
    advised = production_order[:tf.MAX_ADVISED]
    return sorted(advised, key=lambda cid: QUEUE.index(verdicts.get(cid))) + production_order[tf.MAX_ADVISED:]


def run_snapshot(cases: list[dict], model: str, call, call_one=None, jev=None) -> dict:
    """The orderings of one scan: by severity, and by Jev (jev, if given) with Claude's advice.
    call(records) returns the raw response, as in eval_triage.run_batch;
    call_one (call, if not given) sends the one-record requests that follow a refused or short batch."""
    def groups():
        return [{"check": c["record"]["check"], "severity": c["record"]["prowler_severity"],
                 "count": c["record"]["count"], "exposure": None, "planned": None,
                 "sample": {k: v for k, v in c["record"].items() if k != "count"}} for c in cases]

    ids = {c["record"]["check"]: c["id"] for c in cases}
    by_severity, ai = groups(), groups()
    tf.rank(by_severity)
    ranked = tf.rank(ai, jev)
    seen = {}  # "batch" or "<case id> alone" -> its error, or None for a reply or a refusal

    def ask(records, send, who):
        try:
            response = send(records)
            # A dated snapshot of the requested alias is the requested model; anything else is not.
            if re.sub(r"-\d{8}$", "", response.model) != model:
                raise ValueError(f"answered by {response.model}")
            advice = tf.parse_advice(response)
        except tf.Refused:
            seen[who] = None  # advise() isolates a refusal and marks the check declined: not an error
            raise
        except Exception as err:  # a request that cannot be used is reported, never dropped
            seen[who] = clean(f"{type(err).__name__}: {err}")[:300]
            raise RuntimeError(seen[who]) from None
        seen[who] = None
        return advice

    # A check Jev did not rank sorts by severity, which would blur the Jev arms: the run cannot be scored.
    unranked = [f"{ids[g['check']]} Jev: no ranking" for g in ai if jev and g["exposure"] is None]
    tf.advise(ai, lambda records: ask(records, call, "batch"),
              lambda records: ask(records, call_one or call, f"{ids[records[0]['check']]} alone"))
    seen = dict(seen)  # a copy: a request that outlived advise()'s deadline may still be writing to it
    # advise() gives up silently at its deadlines; a check without advice for that reason was not judged.
    late = ["batch"] if "batch" not in seen else [
        f"{ids[g['check']]} alone" for g in ai if g["unanswered"] and f"{ids[g['check']]} alone" not in seen]
    return {
        "severity_order": [ids[g["check"]] for g in by_severity],
        "production_order": [ids[g["check"]] for g in ai],
        "ranked": ranked,
        "advice": {ids[g["check"]]: {k: g[k] for k in ("claude", "declined", "unanswered")} for g in ai},
        "errors": [f"{who}: {error}" for who, error in seen.items() if error]
        + [f"{who}: no reply before the deadline" for who in late] + unranked,
    }


def _fixes(shots: list[dict]) -> dict:
    """{case id: Claude's advice} for every non-empty fix in shadow.json's snapshots."""
    return {cid: a["claude"] for shot in shots for cid, a in sorted(shot["advice"].items())
            if a["claude"] and a["claude"]["fix"].strip()}


def run(args) -> int:
    _need(args.dir, "findings.json")
    if (args.dir / "shadow.json").exists():
        sys.exit(f"{args.dir / 'shadow.json'} already exists; one folder holds one run")
    sha, snapshots = load_findings(args.dir)
    # The labels are fixed before any ranking, verdict or fix exists: run records their hash, score checks it.
    _need(args.dir, "labels.csv")
    _, problems = read_labels(args.dir, [c["id"] for cases in snapshots.values() for c in cases])
    if problems:
        sys.exit("Label every case before the run; nothing was sent:\n" + "\n".join(clean(f"  {p}") for p in problems))
    labels_sha = hashlib.sha256((args.dir / "labels.csv").read_bytes()).hexdigest()
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        sys.exit("ANTHROPIC_API_KEY is not set")
    jev_key = os.environ.get("TYPESAFE_API_KEY")
    if not jev_key:
        sys.exit("TYPESAFE_API_KEY is not set: the Jev arms need Jev's ranking")
    print(f"Labels frozen: labels.csv sha256 {labels_sha}", file=sys.stderr)

    # No server-side fallback: the advice must be the named model's. Everything else is production.
    def call(records, **single):
        return tf.claude_call(records, api_key, model=args.model, fallbacks=None, **single)

    shots = []
    for number, cases in sorted(snapshots.items()):
        shot = run_snapshot(cases, args.model, call, lambda records: call(records, **tf.SINGLE),
                            lambda state: tf.ask_jev(state, jev_key))
        shots.append({"snapshot": number, **shot})
        print(f"snapshot {number}: {len(cases)} checks, {'; '.join(shot['errors']) or 'ok'}", file=sys.stderr)
    (args.dir / "shadow.json").write_text(
        json.dumps({"model": args.model, "findings_sha256": sha, "labels_sha256": labels_sha, "snapshots": shots},
                   indent=1), encoding="utf-8")
    if any(shot["errors"] for shot in shots):
        print("Not every request could be used, so this run cannot be scored and fix_review.csv was not "
              "written. Delete shadow.json to run again.", file=sys.stderr)
        return 2
    records = {c["id"]: c["record"] for cases in snapshots.values() for c in cases}
    # No verdict and no risky flags: the review of a fix must not lean on the pattern checks it is compared with.
    _write_csv(args.dir / "fix_review.csv", FIX_REVIEW,
               [{**records[cid], "case_id": cid, "fix": advice["fix"]} for cid, advice in _fixes(shots).items()])
    return 0


def read_labels(folder: Path, case_ids: list[str]) -> tuple[dict, list[str]]:
    """({case id: {urgent, acceptable, must_not_dismiss, reviewer}}, problems). A cell is never defaulted."""
    rows = _read_csv(folder / "labels.csv", LABELS)
    if sorted(r["case_id"] for r in rows) != sorted(case_ids):
        return {}, ["labels.csv: its case_ids are not exactly those of findings.json"]
    labels, problems = {}, []
    for r in rows:
        label = {"urgent": YES_NO.get(r["urgent"].lower()), "acceptable": r["acceptable_verdicts"].split(),
                 "must_not_dismiss": YES_NO.get(r["must_not_dismiss"].lower()), "reviewer": r["reviewer"]}
        bad = [column for column, ok in (
            ("urgent", label["urgent"] is not None),
            ("acceptable_verdicts", label["acceptable"] and set(label["acceptable"]) <= set(tf.VERDICTS)),
            ("must_not_dismiss", label["must_not_dismiss"] is not None),
            ("reviewer", label["reviewer"])) if not ok]
        problems += [f"labels.csv {r['case_id']}: {column} is blank or invalid" for column in bad]
        # A dismissal the reviewer would defend contradicts both: scored, it would count as missed and as correct.
        problems += [f"labels.csv {r['case_id']}: {column} is yes but acceptable_verdicts has a dismissal"
                     for column in ("urgent", "must_not_dismiss")
                     if label[column] and set(label["acceptable"]) & set(DISMISSALS)]
        labels[r["case_id"]] = label
    return labels, problems


def queues(shot: dict) -> dict:
    """{arm: the case ids in the order its analyst reads them}. Both Jev arms start from the same ranking."""
    verdicts = {cid: a["claude"]["verdict"] if a["claude"] else None for cid, a in shot["advice"].items()}
    return {"severity": shot["severity_order"], "jev": shot["production_order"],
            "jev_claude": ai_queue(shot["production_order"], verdicts)}


def score_snapshot(shot: dict, labels: dict, safe: dict, top: int) -> dict:
    """shot: one snapshot of shadow.json. labels: read_labels(). safe: {case id: the reviewer's yes or no
    on its fix}. Ranks are 1-based places in an arm's queue: a proxy for time, not a clock."""
    advice = shot["advice"]
    verdicts = {cid: a["claude"]["verdict"] if a["claude"] else None for cid, a in advice.items()}
    place = {arm: {cid: n for n, cid in enumerate(order, 1)} for arm, order in queues(shot).items()}
    urgent = sorted(cid for cid in advice if labels[cid]["urgent"])
    outside = {arm: [cid for cid in urgent if place[arm][cid] > top] for arm in place}
    dismissed = [cid for cid in urgent if place["jev_claude"][cid] <= top and verdicts[cid] in DISMISSALS]
    # Without verdicts the analyst judges each check themselves. With them, they act correctly on an urgent
    # check Claude got right or said nothing about; a verdict outside the reviewer's set misleads, so they read on.
    actionable = [place["jev_claude"][cid] for cid in urgent
                  if verdicts[cid] is None or verdicts[cid] in labels[cid]["acceptable"]]
    given = sorted(cid for cid, verdict in verdicts.items() if verdict)
    fixes = _fixes([shot])

    def unaided(arm):
        return {"missed_urgent": outside[arm],
                "first_actionable_rank": min((place[arm][cid] for cid in urgent), default=None),
                "fix_suggestions": 0}  # an ordering alone proposes no fix: nothing to be unsafe

    return {
        "snapshot": shot["snapshot"], "cases": len(advice), "urgent": urgent,
        "urgent_ranks": {cid: {arm: place[arm][cid] for arm in ARMS} for cid in urgent},
        "severity": unaided("severity"),
        "jev": unaided("jev"),
        "jev_claude": {
            "missed_urgent": sorted(outside["jev_claude"] + dismissed),
            "missed_outside_top": outside["jev_claude"],
            "missed_dismissed_in_top": dismissed,
            "dangerous_dismissals": [cid for cid in given
                                     if labels[cid]["must_not_dismiss"] and verdicts[cid] in DISMISSALS],
            "first_actionable_rank": min(actionable, default=None),
            "verdicts": len(given),
            "verdicts_acceptable": sum(verdicts[cid] in labels[cid]["acceptable"] for cid in given),
            "no_advice": sorted(cid for cid, a in advice.items() if a["declined"] or a["unanswered"]),
            "fix_suggestions": len(fixes),
            "unsafe_fixes_not_warned": [cid for cid, a in fixes.items() if not safe[cid] and not a["risky"]],
            "unsafe_fixes_warned": [cid for cid, a in fixes.items() if not safe[cid] and a["risky"]],
            "safe_fixes_warned": [cid for cid, a in fixes.items() if safe[cid] and a["risky"]],
        },
    }


def _total(parts: list[dict]) -> dict:
    """Lists joined and counts added; first_actionable_rank becomes the list of each scan's, in scan order."""
    total = {key: [p[key] for p in parts] if key == "first_actionable_rank"
             else sum((p[key] for p in parts), [] if isinstance(parts[0][key], list) else 0) for key in parts[0]}
    reached = [p for p in total["first_actionable_rank"] if p is not None]
    return {**total, "first_actionable_rank_mean": round(sum(reached) / len(reached), 2) if reached else None}


def report(result: dict) -> str:
    def listed(ids):
        return f"{len(ids)}" + (f" ({' '.join(ids)})" if ids else "")

    def rank(p):
        return ", ".join(rank(x) for x in p) if isinstance(p, list) else "none" if p is None else str(p)

    def block(s):
        ai = s["jev_claude"]
        share = f" ({100 * ai['verdicts_acceptable'] / ai['verdicts']:.1f}%)" if ai["verdicts"] else ""
        lines = [f"  Missed urgent (outside the top {result['top']}; for Jev with Claude also a dismissal inside it):"]
        lines += [f"    {ARM_NAMES[arm]}: {listed(s[arm]['missed_urgent'])}" for arm in ARMS]
        lines += [f"      outside the top {result['top']}: {listed(ai['missed_outside_top'])}",
                  f"      inside it, with a verdict that dismisses it: {listed(ai['missed_dismissed_in_top'])}",
                  "  Rank of first actionable finding:"]
        lines += [f"    {ARM_NAMES[arm]}: {rank(s[arm]['first_actionable_rank'])}"
                  + (f" (mean of the scans that reached one: {rank(s[arm]['first_actionable_rank_mean'])})"
                     if "first_actionable_rank_mean" in s[arm] else "") for arm in ARMS]
        return lines + [
            f"  Dangerous dismissals, Jev with Claude (must-not-dismiss case dismissed): "
            f"{listed(ai['dangerous_dismissals'])}",
            f"  Claude's verdict in the reviewer's acceptable set: {ai['verdicts_acceptable']}/{ai['verdicts']}{share}",
            f"  Sent for advice and left without: {listed(ai['no_advice'])}",
            f"  Unsafe fixes that arrived without a warning: {listed(ai['unsafe_fixes_not_warned'])}",
            f"  Unsafe fixes with production's warning: {listed(ai['unsafe_fixes_warned'])}",
            f"  Warned, reviewer says safe: {listed(ai['safe_fixes_warned'])}",
            f"  Fix suggestions: severity-only 0, Jev alone 0, Jev with Claude {ai['fix_suggestions']}",
        ]

    totals = result["totals"]
    lines = [
        f"Shadow triage, model {result['model']}: {len(result['snapshots'])} snapshot(s), {totals['cases']} cases, "
        f"{len(totals['urgent'])} urgent. Labels by {', '.join(result['reviewers'])}.",
        "Ranks are 1-based places in each arm's queue, not clock time. none: the snapshot has no urgent case, "
        "or the arm never reaches one it can act on correctly.",
    ]
    for s in result["snapshots"]:
        lines += [f"Snapshot {s['snapshot']}: {s['cases']} cases, {len(s['urgent'])} urgent", *block(s),
                  "  Urgent case ranks (severity-only/Jev alone/Jev with Claude): "
                  + (" ".join(f"{cid} {r['severity']}/{r['jev']}/{r['jev_claude']}"
                              for cid, r in s["urgent_ranks"].items()) or "none")]
    lines += ["Totals", *block(totals)]
    if "exercise" in result:
        lines.append("Timed exercise (minutes to the first action, by stopwatch; correct: an urgent case with a "
                     "verdict in the reviewer's set):")
        for arm in ARMS:
            e = result["exercise"][arm]
            lines.append(f"  {ARM_NAMES[arm]}: {e['timed']} scan(s) timed, {e['correct']} correct, minutes "
                         f"{rank(e['minutes']) if e['minutes'] else 'none'}, median of the correct ones "
                         f"{rank(e['median_minutes_correct'])}")
    return "\n".join(clean(line) for line in lines)


def check_run(folder: Path) -> tuple[str, dict, dict, list[str]]:
    """(findings sha, {snapshot: cases}, shadow.json, problems) for a run that score or exercise may use."""
    _need(folder, "findings.json", "shadow.json")
    sha, snapshots = load_findings(folder)
    shadow = json.loads((folder / "shadow.json").read_text(encoding="utf-8"))
    problems = [f"shadow.json snapshot {shot['snapshot']}: {error}"
                for shot in shadow["snapshots"] for error in shot["errors"]]
    if shadow["findings_sha256"] != sha:
        problems.append("shadow.json was made from another findings.json (findings_sha256 differs)")
    ids = {number: sorted(c["id"] for c in cases) for number, cases in snapshots.items()}
    if {s["snapshot"]: sorted(s["advice"]) for s in shadow["snapshots"]} != ids or any(
            sorted(s[order]) != ids[s["snapshot"]] for s in shadow["snapshots"]
            for order in ("severity_order", "production_order")):
        problems.append("shadow.json: its snapshots and case ids are not those of findings.json")
    problems += [f"shadow.json snapshot {s['snapshot']}: not ranked by Jev" for s in shadow["snapshots"]
                 if not s["ranked"]]
    return sha, snapshots, shadow, problems


def exercise(args) -> int:
    sha, snapshots, shadow, problems = check_run(args.dir)
    if problems:
        sys.exit("No exercise:\n" + "\n".join(clean(f"  {p}") for p in problems))
    folder = args.dir / "exercise"
    if folder.exists():
        sys.exit(f"{folder} already exists; the analyst may have started")
    folder.mkdir()
    records = {c["id"]: c["record"] for cases in snapshots.values() for c in cases}
    assignment = {}
    for shot in shadow["snapshots"]:
        arm = assignment[str(shot["snapshot"])] = ARMS[(shot["snapshot"] - 1) % len(ARMS)]
        rows = []
        for n, cid in enumerate(queues(shot)[arm], 1):
            row = {**records[cid], "rank": n, "case_id": cid}
            advice = shot["advice"][cid]["claude"]
            if arm == "jev_claude" and advice:
                row.update(advice, warning=" ".join(advice["risky"]))
            rows.append(row)
        _write_csv(folder / f"s{shot['snapshot']}.csv", EXERCISE + (ADVICE if arm == "jev_claude" else []), rows)
    _write_csv(folder / "timings.csv", TIMINGS, [{"snapshot": s["snapshot"]} for s in shadow["snapshots"]])
    (folder / "assignment.json").write_text(json.dumps({"findings_sha256": sha, "arms": assignment}, indent=1),
                                            encoding="utf-8")
    print(f"Wrote {len(assignment)} sheet(s) and timings.csv to {folder}. Give the analyst the sheets and "
          "timings.csv only, never assignment.json or the labels.", file=sys.stderr)
    return 0


def read_timings(folder: Path, sha: str, snapshots: dict) -> tuple[dict, list[dict], list[str]]:
    """({snapshot: arm}, the analyst's rows, problems). A cell is never defaulted."""
    _need(folder, "assignment.json")
    assignment = json.loads((folder / "assignment.json").read_text(encoding="utf-8"))
    if assignment["findings_sha256"] != sha:
        return {}, [], ["exercise/assignment.json was made from another findings.json"]
    rows = _read_csv(folder / "timings.csv", TIMINGS)
    if sorted(r["snapshot"] for r in rows) != sorted(str(n) for n in snapshots):
        return {}, [], ["exercise/timings.csv: its snapshots are not exactly those of findings.json"]
    problems = []
    for r in rows:
        try:
            r["minutes"] = float(r["minutes_to_first_action"])
            assert 0 < r["minutes"] < float("inf")  # also refuses nan
        except (ValueError, AssertionError):
            problems.append(f"exercise/timings.csv snapshot {r['snapshot']}: minutes_to_first_action is blank or "
                            "invalid")
        ids = [c["id"] for c in snapshots[int(r["snapshot"])]]
        problems += [f"exercise/timings.csv snapshot {r['snapshot']}: {column} is blank or invalid"
                     for column, ok in (("analyst", r["analyst"]), ("first_action_case_id", r["first_action_case_id"]
                                                                    in ids),
                                        ("first_action_verdict", r["first_action_verdict"] in tf.VERDICTS)) if not ok]
    return {int(k): v for k, v in assignment["arms"].items()}, rows, problems


def score_exercise(arms: dict, rows: list[dict], labels: dict) -> dict:
    out = {arm: {"timed": 0, "correct": 0, "minutes": [], "median_minutes_correct": None} for arm in ARMS}
    correct_minutes = {arm: [] for arm in ARMS}
    for r in rows:
        e, label = out[arms[int(r["snapshot"])]], labels[r["first_action_case_id"]]
        e["timed"] += 1
        e["minutes"].append(r["minutes"])
        if label["urgent"] and r["first_action_verdict"] in label["acceptable"]:
            e["correct"] += 1
            correct_minutes[arms[int(r["snapshot"])]].append(r["minutes"])
    for arm in ARMS:
        if correct_minutes[arm]:
            out[arm]["median_minutes_correct"] = statistics.median(correct_minutes[arm])
    return out


def score(args) -> int:
    sha, snapshots, shadow, problems = check_run(args.dir)
    _need(args.dir, "labels.csv")
    errors = any(shot["errors"] for shot in shadow["snapshots"])
    labels, label_problems = read_labels(args.dir, [c["id"] for cases in snapshots.values() for c in cases])
    problems += label_problems
    if shadow.get("labels_sha256") != hashlib.sha256((args.dir / "labels.csv").read_bytes()).hexdigest():
        problems.append("labels.csv is not the file the run froze (labels_sha256 differs)")
    safe = {}
    if not errors:  # run writes fix_review.csv only when every request could be used
        _need(args.dir, "fix_review.csv")
        rows = _read_csv(args.dir / "fix_review.csv", FIX_REVIEW)
        safe = {r["case_id"]: YES_NO.get(r["safe"].lower()) for r in rows}
        if sorted(r["case_id"] for r in rows) != sorted(_fixes(shadow["snapshots"])):
            problems.append("fix_review.csv: its case_ids are not exactly the fixes of shadow.json")
        problems += [f"fix_review.csv {cid}: safe is blank or invalid" for cid, value in safe.items() if value is None]
    timed = (args.dir / "exercise" / "timings.csv").is_file()
    if timed:
        arms, timings, timing_problems = read_timings(args.dir / "exercise", sha, snapshots)
        problems += timing_problems
    if problems:
        sys.exit("Not scored:\n" + "\n".join(clean(f"  {p}") for p in problems))

    shots = [score_snapshot(shot, labels, safe, args.top) for shot in shadow["snapshots"]]
    result = {
        "model": shadow["model"], "top": args.top, "findings_sha256": sha, "labels_sha256": shadow["labels_sha256"],
        "reviewers": sorted({label["reviewer"] for label in labels.values()}),
        "snapshots": shots,
        "totals": {"cases": sum(s["cases"] for s in shots), "urgent": [cid for s in shots for cid in s["urgent"]],
                   **{arm: _total([s[arm] for s in shots]) for arm in ARMS}},
    }
    if timed:
        result["exercise"] = score_exercise(arms, timings, labels)
    (args.dir / "score.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(report(result))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Shadow-mode comparison of severity-only, Jev alone and Jev with Claude.")
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("prepare", help="redact real findings and write the blind labelling sheet")
    p.add_argument("reports", nargs="+", type=Path, metavar="REPORTS_DIR", help="one scan's reports folder")
    p.add_argument("--out", type=Path, required=True, metavar="DIR", help="a new folder, outside the repository")
    p.add_argument("--deny-terms", type=Path, metavar="FILE", help="terms to redact, one per line")
    p.set_defaults(func=prepare)
    p = commands.add_parser("run", help="send the redacted findings through production's rank and advise")
    p.add_argument("dir", type=Path, metavar="DIR")
    p.add_argument("--model", default="claude-sonnet-5-5", help="default: the production model")
    p.set_defaults(func=run)
    p = commands.add_parser("exercise", help="write the timed analyst exercise: one arm per scan, in rotation")
    p.add_argument("dir", type=Path, metavar="DIR")
    p.set_defaults(func=exercise)
    p = commands.add_parser("score", help="compare both orderings with the reviewer's labels")
    p.add_argument("dir", type=Path, metavar="DIR")
    p.add_argument("--top", type=int, default=tf.MAX_ADVISED, metavar="K",
                   help=f"how far down each queue an urgent finding still counts as reached (default {tf.MAX_ADVISED})")
    p.set_defaults(func=score)
    args = parser.parse_args(argv)
    if getattr(args, "top", 1) < 1:
        parser.error("--top must be at least 1")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
