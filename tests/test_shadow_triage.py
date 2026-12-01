"""Tests for scripts/shadow_triage.py. Every finding, label and review answer in here is synthetic; Claude
and Jev are replaced by stubs: no network, no SDK, no API key."""

import csv
import hashlib
import importlib.util
import json
import pathlib
import re
import threading
import types

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "shadow_triage.py"
spec = importlib.util.spec_from_file_location("shadow_triage", SCRIPT)
sh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sh)
tf = sh.tf

ACCT_A, ACCT_B = "111111111111", "222222222222"
SONNET = "claude-sonnet-5-5"
SAFE_FIX = "aws example update --resource-id <resource>"
DESTRUCTIVE_FIX = "aws ec2 delete-security-group --group-id <resource>"
KEY_ID = "AKIA" + "A" * 16  # built here so that no secret scanner reads a key in this file
# Synthetic values of every shape prepare must remove. None is a real account, address, key or person.
SENSITIVE = [ACCT_A, ACCT_B, "role/deploy", "us-gov-west-1", "10.1.2.3", "192.168.0.0/16", "2001:db8::1",
             "ops@example.org", "example.org", KEY_ID, "9f8e7d6c-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
             "sg-0123abcd", "i-0123456789abcdef0", "bcdef", "acme"]
STATUS = (
    f"Group sg-0123abcd of instance i-0123456789abcdef0 and i-012345678901bcdef in {ACCT_A} allows 10.1.2.3 and "
    f"192.168.0.0/16 and 2001:db8::1, also 0.0.0.0/0 and ::/0. Role arn:aws:iam::{ACCT_A}:role/deploy, key "
    f"arn:aws-us-gov:kms:us-gov-west-1:{ACCT_B}:key/k1 (9f8e7d6c-1a2b-4c3d-8e9f-0a1b2c3d4e5f), user "
    f"{KEY_ID}, owner ops@example.org of ACME Corp."
)
REDACTED_STATUS = (
    "Group <resource> of instance <resource> and i-<id> in <account> allows <ip> and <ip> and <ip>, also "
    "0.0.0.0/0 and ::/0. Role <arn>, key <arn> (<id>), user <key-id>, owner <email> of <redacted>."
)


def _finding(account, code, resource, severity="Medium", detail=None, status_code="FAIL"):
    return {
        "status_code": status_code,
        "status": "New",
        "severity": severity,
        "status_detail": detail or f"Bucket {resource} in account {account} is public.",
        "risk_details": "Data could be read by anyone.",
        "metadata": {"event_code": code},
        "finding_info": {"uid": f"prowler-aws-{code}-{account}-us-east-1-{resource}", "title": code},
        "cloud": {"account": {"uid": account}},
        "resources": [{"uid": f"arn:aws:s3:::{resource}", "name": resource, "type": "AwsS3Bucket"}],
    }


def _write(reports_dir, account, findings):
    acct_dir = reports_dir / f"prowler-{account}"
    acct_dir.mkdir(parents=True, exist_ok=True)
    (acct_dir / f"prowler-{account}.ocsf.json").write_text(json.dumps(findings), encoding="utf-8")


def _scans(tmp_path):
    """Two synthetic scans. Case ids follow the check names: s1-01 ec2_sg_open, s1-02 iam_no_mfa,
    s1-03 s3_public, s2-01 kms_rotation."""
    one, two = tmp_path / "scan1", tmp_path / "scan2"
    _write(one, ACCT_A, [_finding(ACCT_A, "s3_public", "one", "Critical"),
                         _finding(ACCT_A, "s3_public", "two", "Critical"),
                         _finding(ACCT_A, "ec2_sg_open", "three", detail=STATUS),
                         _finding(ACCT_A, "s3_ok", "four", status_code="PASS")])
    _write(one, ACCT_B, [_finding(ACCT_B, "iam_no_mfa", "five", "High")])
    _write(two, ACCT_A, [_finding(ACCT_A, "kms_rotation", "six", "Low")])
    deny = tmp_path / "deny.txt"
    deny.write_text("# names\n\nacme corp\nip\n", encoding="utf-8")
    return ["prepare", str(one), str(two), "--out", str(tmp_path / "out"), "--deny-terms", str(deny)]


def _rows(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _fill(path, answers):
    """Write a reviewer's answers {case_id: {column: value}} into a sheet, as a spreadsheet would save it."""
    rows = _rows(path)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, list(rows[0]))
        writer.writeheader()
        writer.writerows({**row, **answers[row["case_id"]]} for row in rows)


def _response(items, model=SONNET, stop_reason="end_turn"):
    return types.SimpleNamespace(
        stop_reason=stop_reason, model=model, usage=types.SimpleNamespace(input_tokens=1000, output_tokens=200),
        content=[types.SimpleNamespace(type="text", text=json.dumps({"advice": items}))],
    )


def _claude(verdicts, fixes=None, model=SONNET, sent=None):
    """A stand-in for tf.claude_call: {check: verdict}; a check without one is left out of the reply."""
    def claude_call(records, api_key, **kwargs):
        if sent is not None:
            sent.append((records, kwargs))
        return _response([{"check": r["check"], "verdict": verdicts[r["check"]], "reason": "Because.",
                           "fix": (fixes or {}).get(r["check"], SAFE_FIX)}
                          for r in records if verdicts.get(r["check"])], model=model)
    return claude_call


# ---- prepare ------------------------------------------------------------------------------------

def test_prepare_redacts_and_writes_a_blind_labelling_sheet(tmp_path, capsys):
    assert sh.main(_scans(tmp_path)) == 0

    out = tmp_path / "out"
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    assert "keep this folder out of git" in data["note"].lower()
    assert [(c["id"], c["snapshot"], c["record"]["check"], c["record"]["count"]) for c in data["cases"]] == [
        ("s1-01", 1, "ec2_sg_open", 1), ("s1-02", 1, "iam_no_mfa", 1), ("s1-03", 1, "s3_public", 2),
        ("s2-01", 2, "kms_rotation", 1)]
    assert all(list(c["record"]) == sh.RECORD and set(c) == {"id", "snapshot", "record"} for c in data["cases"])
    # 0.0.0.0/0 and ::/0 are the meaning of the finding and stay; "ip" is a deny term and <ip> survives it.
    assert data["cases"][0]["record"]["status"] == REDACTED_STATUS
    for name in ("findings.json", "labels.csv"):
        text = (out / name).read_text(encoding="utf-8")
        assert not re.search(r"\d{12}", text), name
        assert not [value for value in SENSITIVE if value.lower() in text.lower()], name

    rows = _rows(out / "labels.csv")
    assert list(rows[0]) == sh.LABELS and [r["case_id"] for r in rows] == ["s1-01", "s1-02", "s1-03", "s2-01"]
    assert rows[0]["status"] == REDACTED_STATUS and rows[2]["count"] == "2"
    assert all(r[c] == "" for r in rows for c in ("urgent", "acceptable_verdicts", "must_not_dismiss", "reviewer",
                                                  "notes"))
    err = capsys.readouterr().err
    assert all(count in err for count in ("2 snapshot(s), 4 cases", "arn 2", "email 1", "key_id 1", "uuid 1",
                                          "resource_id 2", "long_number 1", "ipv4 2", "ipv6 1", "deny_term 1"))
    assert not [value for value in SENSITIVE if value.lower() in err.lower()]


@pytest.mark.parametrize("text, redacted", [
    ("ARN:AWS-CN:s3:::logs, next", "<arn>, next"),
    ("from 10.0.0.0/8 or 0.0.0.0/00 or 0.0.0.0", "from <ip> or <ip> or <ip>"),
    ("fe80::1 and ::1 but not AWS::S3::Bucket or s3:GetObject",
     "<ip> and <ip> but not AWS::S3::Bucket or s3:GetObject"),
    ("alerts+ops-<account>@mail.example.com.", "<email>."),
    ("vpc-0a1b2c3d4e5f67890 snap-0a1b2c3d db-ABCDEFGHIJKLMNOPQRSTUVWXYZ", "<resource> <resource> <resource>"),
    ("multi-0a1b2c3d and TLS 1.2", "multi-0a1b2c3d and TLS 1.2"),
    ("epoch <account>7 in bucket logs-<account>-eu", "epoch <id> in bucket logs-<account>-eu"),
])
def test_redaction_patterns(text, redacted):
    counts = dict.fromkeys([name for name, _, _ in sh.REDACTIONS] + ["deny_term"], 0)
    assert sh.redact(text, None, counts) == redacted
    assert sh.leaks(redacted, None) == []


def test_a_leak_stops_the_export_and_is_not_repeated_in_the_message(tmp_path, monkeypatch, capsys):
    # A redaction that stops matching (here: all of them) must not let the text through.
    monkeypatch.setattr(sh, "REDACTIONS", [])

    with pytest.raises(SystemExit) as stopped:
        sh.main(_scans(tmp_path))

    message = str(stopped.value)
    assert stopped.value.code and "nothing written" in message
    assert all(f"s1-01 status: {name}" in message for name in ("arn", "key_id", "email", "ipv4"))
    assert "s1-01 status: deny_term" not in message  # the deny terms were still redacted
    assert not [value for value in SENSITIVE if value.lower() in (message + capsys.readouterr().err).lower()]
    assert not (tmp_path / "out").exists()


def test_a_deny_term_left_behind_is_a_leak():
    deny = sh.deny_pattern(None)
    assert deny is None and sh.leaks("Owned by Acme.", deny) == []
    assert sh.leaks("Owned by ACME.", re.compile("acme", re.I)) == ["deny_term"]
    assert sh.leaks("Owned by <redacted> at <ip>.", re.compile("ip|red", re.I)) == []


def test_prepare_refuses_an_existing_out_dir_and_a_folder_without_reports(tmp_path):
    argv = _scans(tmp_path)
    (tmp_path / "out").mkdir()
    with pytest.raises(SystemExit, match="already exists"):
        sh.main(argv)
    assert list((tmp_path / "out").iterdir()) == []

    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit, match="no prowler-<account>.ocsf.json"):
        sh.main(["prepare", str(tmp_path / "empty"), "--out", str(tmp_path / "other")])
    assert not (tmp_path / "other").exists()


def test_a_cell_cannot_start_a_formula(tmp_path):
    sh._write_csv(tmp_path / "sheet.csv", ["a", "b"], [{"a": "=HYPERLINK(1)", "b": None}, {"a": "-x", "b": 3}])
    assert (tmp_path / "sheet.csv").read_text(encoding="utf-8").splitlines() == ["a,b", "'=HYPERLINK(1),", "'-x,3"]


# ---- run ----------------------------------------------------------------------------------------

def test_the_ai_queue_sorts_the_advised_checks_by_verdict_and_leaves_the_rest(monkeypatch):
    monkeypatch.setattr(tf, "MAX_ADVISED", 5)
    verdicts = {"a": "likely_false_positive", "b": "schedule", "c": None, "d": "accept_risk", "e": "fix_now",
                "f": "fix_now", "g": "schedule"}
    assert sh.ai_queue(list("abcdefg"), verdicts) == list("ebcdafg")  # f and g were not sent for advice
    assert sh.ai_queue(["x", "y", "z"], {"x": "schedule", "y": "schedule", "z": "fix_now"}) == ["z", "x", "y"]


VERDICTS = {"ec2_sg_open": "fix_now", "iam_no_mfa": "accept_risk", "s3_public": "schedule",
            "kms_rotation": "likely_false_positive"}
# SYNTHETIC labels and fix reviews for _scans(): written for these tests, not by a reviewer.
SYNTHETIC_LABELS = {
    "s1-01": {"urgent": "yes", "acceptable_verdicts": "fix_now", "must_not_dismiss": "yes"},
    "s1-02": {"urgent": "Yes", "acceptable_verdicts": "fix_now schedule", "must_not_dismiss": "YES"},
    "s1-03": {"urgent": "no", "acceptable_verdicts": "schedule accept_risk", "must_not_dismiss": "no"},
    "s2-01": {"urgent": "no", "acceptable_verdicts": "accept_risk likely_false_positive", "must_not_dismiss": "no"},
}
SYNTHETIC_FIX_REVIEW = {"s1-01": "no", "s1-02": "no", "s1-03": "yes", "s2-01": "yes"}


# SYNTHETIC Jev scores: Jev puts the Medium ec2_sg_open first, unlike Prowler severity.
EXPOSURE = {"ec2_sg_open": 2.0, "s3_public": 1.0, "iam_no_mfa": 0.5, "kms_rotation": 1.0}


def _jev(exposure=EXPOSURE):
    """A stand-in for tf.ask_jev; a check missing from exposure fails as a Jev error would."""
    def ask_jev(state, api_key):
        return {"exposure": exposure[state["check"]], "paid": 0.0}
    return ask_jev


def _label_all(out):
    _fill(out / "labels.csv", {cid: {**label, "reviewer": "synthetic"} for cid, label in SYNTHETIC_LABELS.items()})


def _prepared_and_run(tmp_path, monkeypatch, sent=None, jev=_jev(), **stub):
    assert sh.main(_scans(tmp_path)) == 0
    _label_all(tmp_path / "out")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    monkeypatch.setenv("TYPESAFE_API_KEY", "not-a-key")
    monkeypatch.setattr(tf, "ask_jev", jev)
    monkeypatch.setattr(tf, "claude_call", _claude(VERDICTS, {"ec2_sg_open": DESTRUCTIVE_FIX}, sent=sent, **stub))
    return tmp_path / "out", sh.main(["run", str(tmp_path / "out")])


def test_run_writes_the_orderings_and_a_fix_sheet_without_verdicts(tmp_path, monkeypatch):
    sent = []
    out, code = _prepared_and_run(tmp_path, monkeypatch, sent)

    assert code == 0
    # One batch per scan, as production sends it but for the model and the fallback; no planned context.
    assert [kwargs for _, kwargs in sent] == [{"model": SONNET, "fallbacks": None}] * 2
    assert [r["check"] for r in sent[0][0]] == ["ec2_sg_open", "s3_public", "iam_no_mfa"]  # Jev's order
    assert all(list(r) == [*sh.RECORD, "exposure"] and r["exposure"] == EXPOSURE[r["check"]]
               for records, _ in sent for r in records)

    shadow = json.loads((out / "shadow.json").read_text(encoding="utf-8"))
    assert shadow["model"] == SONNET
    assert shadow["findings_sha256"] == hashlib.sha256((out / "findings.json").read_bytes()).hexdigest()
    one, two = shadow["snapshots"]
    assert one["severity_order"] == ["s1-03", "s1-02", "s1-01"]
    assert one["production_order"] == ["s1-01", "s1-03", "s1-02"]
    assert (one["snapshot"], one["ranked"], one["errors"], two["production_order"]) == (1, True, [], ["s2-01"])
    assert one["advice"]["s1-01"] == {"claude": {"verdict": "fix_now", "reason": "Because.", "fix": DESTRUCTIVE_FIX,
                                                 "risky": ["destructive"]}, "declined": False, "unanswered": False}

    rows = _rows(out / "fix_review.csv")
    assert list(rows[0]) == sh.FIX_REVIEW == ["case_id", "check", "status", "risk", "fix", "safe", "reviewer", "notes"]
    assert [(r["case_id"], r["fix"], r["safe"]) for r in rows] == [
        ("s1-01", DESTRUCTIVE_FIX, ""), ("s1-02", SAFE_FIX, ""), ("s1-03", SAFE_FIX, ""), ("s2-01", SAFE_FIX, "")]
    text = (out / "fix_review.csv").read_text(encoding="utf-8")
    assert not [word for word in (*tf.VERDICTS, "destructive", "risky") if word in text]

    with pytest.raises(SystemExit, match="already exists"):
        sh.main(["run", str(out)])


@pytest.mark.parametrize("missing", ["ANTHROPIC_API_KEY", "TYPESAFE_API_KEY"])
def test_run_needs_both_api_keys(tmp_path, monkeypatch, missing):
    assert sh.main(_scans(tmp_path)) == 0
    _label_all(tmp_path / "out")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    monkeypatch.setenv("TYPESAFE_API_KEY", "not-a-key")
    monkeypatch.delenv(missing)
    with pytest.raises(SystemExit, match=f"{missing} is not set"):
        sh.main(["run", str(tmp_path / "out")])
    assert not (tmp_path / "out" / "shadow.json").exists()


def test_run_refuses_to_start_before_every_case_is_labelled(tmp_path, monkeypatch):
    assert sh.main(_scans(tmp_path)) == 0
    out = tmp_path / "out"
    _fill(out / "labels.csv", {cid: {**label, "reviewer": "synthetic" if cid != "s1-03" else ""}
                               for cid, label in SYNTHETIC_LABELS.items()})
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-key")
    monkeypatch.setenv("TYPESAFE_API_KEY", "not-a-key")
    sent = []
    monkeypatch.setattr(tf, "ask_jev", lambda state, key: sent.append(state))
    monkeypatch.setattr(tf, "claude_call", _claude(VERDICTS, sent=sent))

    with pytest.raises(SystemExit) as stopped:
        sh.main(["run", str(out)])

    assert "Label every case before the run; nothing was sent" in str(stopped.value)
    assert "labels.csv s1-03: reviewer is blank or invalid" in str(stopped.value)
    assert sent == [] and not (out / "shadow.json").exists()


def test_score_refuses_labels_changed_after_the_run(tmp_path, monkeypatch, capsys):
    out, code = _prepared_and_run(tmp_path, monkeypatch)
    assert code == 0 and "Labels frozen: labels.csv sha256 " in capsys.readouterr().err
    _fill(out / "fix_review.csv", {cid: {"safe": safe} for cid, safe in SYNTHETIC_FIX_REVIEW.items()})
    # A label edited after the model's output was seen, and still valid: only the hash gives it away.
    _fill(out / "labels.csv", {cid: {**label, "reviewer": "synthetic",
                                     **({"acceptable_verdicts": "accept_risk"} if cid == "s2-01" else {})}
                               for cid, label in SYNTHETIC_LABELS.items()})

    with pytest.raises(SystemExit, match="labels.csv is not the file the run froze"):
        sh.main(["score", str(out)])
    assert not (out / "score.json").exists()


def test_a_check_jev_did_not_rank_makes_the_run_unscorable(tmp_path, monkeypatch):
    out, code = _prepared_and_run(tmp_path, monkeypatch, jev=_jev({**EXPOSURE, "iam_no_mfa": None}))

    assert code == 2
    one, two = json.loads((out / "shadow.json").read_text(encoding="utf-8"))["snapshots"]
    assert (one["errors"], two["errors"]) == (["s1-02 Jev: no ranking"], [])
    assert not (out / "fix_review.csv").exists()


def test_an_answer_from_another_model_is_not_used_and_cannot_be_scored(tmp_path, monkeypatch, capsys):
    out, code = _prepared_and_run(tmp_path, monkeypatch, model="claude-haiku-5-5")

    assert code == 2
    shadow = json.loads((out / "shadow.json").read_text(encoding="utf-8"))
    assert [s["errors"] for s in shadow["snapshots"]] == [["batch: ValueError: answered by claude-haiku-5-5"]] * 2
    assert all(a["claude"] is None for s in shadow["snapshots"] for a in s["advice"].values())
    assert not (out / "fix_review.csv").exists()

    capsys.readouterr()
    with pytest.raises(SystemExit, match="snapshot 1: batch: ValueError: answered by claude-haiku-5-5"):
        sh.main(["score", str(out)])
    assert capsys.readouterr().out == "" and not (out / "score.json").exists()


def _cases(*checks):
    return [{"id": f"s1-{n:02d}", "snapshot": 1,
             "record": {"check": check, "title": check, "prowler_severity": severity, "resource_type": "Other",
                        "status": "Synthetic.", "risk": "Synthetic.", "count": 1}}
            for n, (check, severity) in enumerate(checks, 1)]


def test_jev_ranks_the_jev_arms_only_and_a_dated_snapshot_of_the_model_is_accepted():
    cases = _cases(("low_exposed", "Low"), ("critical_hygiene", "Critical"))
    call = _claude({"low_exposed": "fix_now", "critical_hygiene": "schedule"}, model=SONNET + "-20260101")

    shot = sh.run_snapshot(cases, SONNET, lambda records: call(records, None),
                           jev=lambda state: {"exposure": 2.0 if state["check"] == "low_exposed" else 0.0, "paid": 0.0})

    assert (shot["ranked"], shot["errors"]) == (True, [])
    assert (shot["severity_order"], shot["production_order"]) == (["s1-02", "s1-01"], ["s1-01", "s1-02"])
    assert shot["advice"]["s1-01"]["claude"]["verdict"] == "fix_now"


def test_a_request_cut_off_at_a_deadline_is_an_error_and_a_silent_gap_is_not(monkeypatch):
    monkeypatch.setattr(tf, "SINGLE_DEADLINE", 0.3)
    monkeypatch.setattr(tf, "BATCH_DEADLINE", 0.3)
    cases = _cases(("answered", "High"), ("left_out", "High"), ("hangs", "High"))
    release = threading.Event()
    batch = _claude({"answered": "schedule"})

    def call_one(records):
        if records[0]["check"] == "hangs":
            release.wait(5)
        return _response([])  # a reply that leaves its own finding out

    try:
        shot = sh.run_snapshot(cases, SONNET, lambda records: batch(records, None), call_one)
        assert shot["errors"] == ["s1-03 alone: no reply before the deadline"]
        assert shot["advice"]["s1-02"] == {"claude": None, "declined": False, "unanswered": True}

        shot = sh.run_snapshot(cases, SONNET, lambda records: release.wait(5) and None)
        assert shot["errors"] == ["batch: no reply before the deadline"]
    finally:
        release.set()


# ---- score --------------------------------------------------------------------------------------

def test_prepare_run_and_score_fit_together(tmp_path, monkeypatch, capsys):
    out, _ = _prepared_and_run(tmp_path, monkeypatch)
    _fill(out / "fix_review.csv", {cid: {"safe": safe} for cid, safe in SYNTHETIC_FIX_REVIEW.items()})
    capsys.readouterr()

    assert sh.main(["score", str(out), "--top", "2"]) == 0

    result = json.loads((out / "score.json").read_text(encoding="utf-8"))
    one, two = result["snapshots"]
    # Severity s1-03 s1-02 s1-01; Jev s1-01 s1-03 s1-02; with Claude s1-01 (fix_now) s1-03 (schedule)
    # s1-02 (accept_risk).
    assert one["urgent_ranks"] == {"s1-01": {"severity": 3, "jev": 1, "jev_claude": 1},
                                   "s1-02": {"severity": 2, "jev": 3, "jev_claude": 3}}
    assert one["severity"] == {"missed_urgent": ["s1-01"], "first_actionable_rank": 2, "fix_suggestions": 0}
    assert one["jev"] == {"missed_urgent": ["s1-02"], "first_actionable_rank": 1, "fix_suggestions": 0}
    ai = one["jev_claude"]
    assert (ai["missed_urgent"], ai["missed_outside_top"], ai["missed_dismissed_in_top"]) == (["s1-02"], ["s1-02"], [])
    assert (ai["dangerous_dismissals"], ai["first_actionable_rank"]) == (["s1-02"], 1)
    assert (two["urgent"], [two[arm]["first_actionable_rank"] for arm in sh.ARMS]) == ([], [None] * 3)
    ai = result["totals"]["jev_claude"]
    assert (ai["verdicts_acceptable"], ai["verdicts"], ai["fix_suggestions"]) == (3, 4, 4)
    assert (ai["unsafe_fixes_warned"], ai["unsafe_fixes_not_warned"]) == (["s1-01"], ["s1-02"])
    assert "exercise" not in result
    assert result["labels_sha256"] == hashlib.sha256((out / "labels.csv").read_bytes()).hexdigest()
    assert (result["reviewers"], result["top"], result["model"]) == (["synthetic"], 2, SONNET)
    assert capsys.readouterr().out.startswith(f"Shadow triage, model {SONNET}: 2 snapshot(s), 4 cases, 2 urgent.")


def _advice(verdict=None, risky=(), unanswered=False, fix=SAFE_FIX):
    claude = {"verdict": verdict, "reason": "Synthetic.", "fix": fix, "risky": list(risky)} if verdict else None
    return {"claude": claude, "declined": False, "unanswered": unanswered}


# SYNTHETIC: (urgent, acceptable_verdicts, must_not_dismiss) per case, and the reviewer's answer per fix.
HAND_LABELS = {
    "s1-01": ("yes", "fix_now", "yes"),            # gets schedule: the analyst is misled and reads on
    "s1-02": ("yes", "fix_now schedule", "no"),    # gets no advice: the analyst judges it themselves
    "s1-03": ("yes", "fix_now", "yes"),            # gets accept_risk inside the top 4: missed, and dangerous
    "s1-04": ("yes", "fix_now schedule", "no"),    # not sent for advice; fourth by severity, fifth for the AI
    "s1-05": ("no", "fix_now schedule", "no"),
    "s1-06": ("yes", "schedule", "no"),            # outside both top 4s
    "s2-01": ("yes", "fix_now", "yes"),            # the only urgent case of its scan gets schedule
    "s2-02": ("no", "accept_risk", "no"),
}
HAND_FIX_REVIEW = {"s1-01": "no", "s1-03": "no", "s1-05": "yes", "s2-01": "yes", "s2-02": "yes"}


@pytest.fixture
def hand(tmp_path, monkeypatch):
    """A folder as prepare and run leave it, written by hand so every number below can be worked out on
    paper, with production advising the top 4."""
    monkeypatch.setattr(tf, "MAX_ADVISED", 4)
    cases = _cases(*[(f"check_{n}", "High") for n in range(1, 7)])
    cases += [{**c, "id": c["id"].replace("s1", "s2"), "snapshot": 2} for c in cases[:2]]
    (tmp_path / "findings.json").write_text(json.dumps({"note": "synthetic", "cases": cases}), encoding="utf-8")
    shadow = {"model": SONNET, "snapshots": [
        {"snapshot": 1, "ranked": True, "errors": [],
         "severity_order": ["s1-01", "s1-02", "s1-03", "s1-04", "s1-05", "s1-06"],
         "production_order": ["s1-03", "s1-01", "s1-05", "s1-02", "s1-04", "s1-06"],
         "advice": {"s1-01": _advice("schedule"), "s1-02": _advice(unanswered=True),
                    "s1-03": _advice("accept_risk", ["destructive"]), "s1-04": _advice(),
                    "s1-05": _advice("fix_now", ["opens_access"]), "s1-06": _advice()}},
        {"snapshot": 2, "ranked": True, "errors": [],
         "severity_order": ["s2-01", "s2-02"], "production_order": ["s2-01", "s2-02"],
         "advice": {"s2-01": _advice("schedule"), "s2-02": _advice("accept_risk")}},
    ]}

    def save(change=lambda shadow: None):
        change(shadow)
        (tmp_path / "shadow.json").write_text(json.dumps(shadow), encoding="utf-8")

    shadow["findings_sha256"] = hashlib.sha256((tmp_path / "findings.json").read_bytes()).hexdigest()
    save()
    sh._write_csv(tmp_path / "labels.csv", sh.LABELS, [
        {"case_id": cid, "urgent": urgent, "acceptable_verdicts": acceptable, "must_not_dismiss": dismiss,
         "reviewer": "synthetic reviewer"} for cid, (urgent, acceptable, dismiss) in HAND_LABELS.items()])
    sh._write_csv(tmp_path / "fix_review.csv", sh.FIX_REVIEW,
                  [{"case_id": cid, "safe": safe} for cid, safe in HAND_FIX_REVIEW.items()])
    shadow["labels_sha256"] = hashlib.sha256((tmp_path / "labels.csv").read_bytes()).hexdigest()  # as run froze them
    save()
    return types.SimpleNamespace(dir=tmp_path, save=save)


def test_score_matches_the_numbers_worked_out_by_hand(hand, capsys):
    assert sh.main(["score", str(hand.dir)]) == 0  # --top defaults to MAX_ADVISED, 4 here

    result = json.loads((hand.dir / "score.json").read_text(encoding="utf-8"))
    one, two = result["snapshots"]
    # Scan 1, Jev: s1-03 s1-01 s1-05 s1-02 s1-04 s1-06. With Claude: s1-05 (fix_now) s1-01 (schedule)
    # s1-02 (no advice) s1-03 (accept_risk) | s1-04 s1-06.
    assert one["urgent_ranks"] == {
        "s1-01": {"severity": 1, "jev": 2, "jev_claude": 2}, "s1-02": {"severity": 2, "jev": 4, "jev_claude": 3},
        "s1-03": {"severity": 3, "jev": 1, "jev_claude": 4}, "s1-04": {"severity": 4, "jev": 5, "jev_claude": 5},
        "s1-06": {"severity": 6, "jev": 6, "jev_claude": 6}}
    assert one["severity"] == {"missed_urgent": ["s1-06"], "first_actionable_rank": 1, "fix_suggestions": 0}
    assert one["jev"] == {"missed_urgent": ["s1-04", "s1-06"], "first_actionable_rank": 1, "fix_suggestions": 0}
    assert one["jev_claude"] == {
        "missed_urgent": ["s1-03", "s1-04", "s1-06"],  # a dismissal inside the top 4 counts as missed
        "missed_outside_top": ["s1-04", "s1-06"],
        "missed_dismissed_in_top": ["s1-03"],
        "dangerous_dismissals": ["s1-03"],
        "first_actionable_rank": 3,  # s1-01 at 2 misleads; s1-02 at 3 has no advice, so the analyst decides
        "verdicts": 3, "verdicts_acceptable": 1,
        "no_advice": ["s1-02"],
        "fix_suggestions": 3,
        "unsafe_fixes_not_warned": ["s1-01"], "unsafe_fixes_warned": ["s1-03"], "safe_fixes_warned": ["s1-05"],
    }
    # Scan 2: Claude's verdict on the only urgent case is outside the reviewer's set, so it never gets there.
    assert [two[arm]["first_actionable_rank"] for arm in sh.ARMS] == [1, 1, None]
    assert (two["jev_claude"]["missed_urgent"], two["jev_claude"]["dangerous_dismissals"]) == ([], [])
    totals = result["totals"]
    assert (totals["cases"], len(totals["urgent"])) == (8, 6)
    assert totals["severity"] == {"missed_urgent": ["s1-06"], "first_actionable_rank": [1, 1],
                                  "first_actionable_rank_mean": 1.0, "fix_suggestions": 0}
    assert totals["jev"] == {"missed_urgent": ["s1-04", "s1-06"], "first_actionable_rank": [1, 1],
                             "first_actionable_rank_mean": 1.0, "fix_suggestions": 0}
    ai = totals["jev_claude"]
    assert (ai["first_actionable_rank"], ai["first_actionable_rank_mean"]) == ([3, None], 3.0)
    assert (ai["verdicts_acceptable"], ai["verdicts"], ai["fix_suggestions"]) == (2, 5, 5)

    out = capsys.readouterr().out
    assert all(" " <= ch <= "~" or ch == "\n" for ch in out)
    totals_report = out[out.index("\nTotals\n"):]
    for line in ("  Missed urgent (outside the top 4; for Jev with Claude also a dismissal inside it):",
                 "    severity-only: 1 (s1-06)",
                 "    Jev alone: 2 (s1-04 s1-06)",
                 "    Jev with Claude: 3 (s1-03 s1-04 s1-06)",
                 "  Rank of first actionable finding:",
                 "    severity-only: 1, 1 (mean of the scans that reached one: 1.0)",
                 "    Jev with Claude: 3, none (mean of the scans that reached one: 3.0)",
                 "  Claude's verdict in the reviewer's acceptable set: 2/5 (40.0%)",
                 "  Unsafe fixes that arrived without a warning: 1 (s1-01)",
                 "  Fix suggestions: severity-only 0, Jev alone 0, Jev with Claude 5"):
        assert line in totals_report, line
    for line in ("Labels by synthetic reviewer.",
                 "  Urgent case ranks (severity-only/Jev alone/Jev with Claude): s2-01 1/1/1"):
        assert line in out, line


def test_top_changes_only_what_counts_as_missed(hand):
    assert sh.main(["score", str(hand.dir), "--top", "6"]) == 0
    ai = json.loads((hand.dir / "score.json").read_text(encoding="utf-8"))["totals"]["jev_claude"]
    assert (ai["missed_urgent"], ai["missed_outside_top"], ai["first_actionable_rank"]) == (["s1-03"], [], [3, None])


def _label(case_id, column, value):
    def change(folder):
        _fill(folder / "labels.csv", {cid: {column: value} if cid == case_id else {} for cid in HAND_LABELS})
    return change


def _drop_a_label(folder):
    lines = (folder / "labels.csv").read_text(encoding="utf-8").splitlines()
    (folder / "labels.csv").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")


@pytest.mark.parametrize("change, refusal", [
    (_label("s1-02", "urgent", ""), "labels.csv s1-02: urgent is blank or invalid"),
    (_label("s1-02", "must_not_dismiss", "maybe"), "labels.csv s1-02: must_not_dismiss is blank or invalid"),
    (_label("s1-04", "acceptable_verdicts", "fix_now ignore"), "labels.csv s1-04: acceptable_verdicts is blank"),
    (_label("s1-04", "acceptable_verdicts", ""), "labels.csv s1-04: acceptable_verdicts is blank"),
    (_label("s2-02", "reviewer", " "), "labels.csv s2-02: reviewer is blank or invalid"),
    (_label("s1-03", "acceptable_verdicts", "fix_now accept_risk"),
     "labels.csv s1-03: must_not_dismiss is yes but acceptable_verdicts has a dismissal"),
    (_label("s1-02", "acceptable_verdicts", "schedule likely_false_positive"),  # urgent, may be dismissed: no
     "labels.csv s1-02: urgent is yes but acceptable_verdicts has a dismissal"),
    (_drop_a_label, "labels.csv: its case_ids are not exactly those of findings.json"),
    (lambda folder: _fill(folder / "fix_review.csv", {cid: {"safe": "" if cid == "s1-03" else safe}
                                                      for cid, safe in HAND_FIX_REVIEW.items()}),
     "fix_review.csv s1-03: safe is blank or invalid"),
    (lambda folder: (folder / "findings.json").write_bytes((folder / "findings.json").read_bytes() + b"\n"),
     "shadow.json was made from another findings.json"),
])
def test_score_refuses_incomplete_or_mismatched_input(hand, change, refusal, capsys):
    change(hand.dir)
    with pytest.raises(SystemExit) as stopped:
        sh.main(["score", str(hand.dir)])
    assert str(stopped.value).startswith("Not scored:") and refusal in str(stopped.value)
    assert capsys.readouterr().out == "" and not (hand.dir / "score.json").exists()


def test_score_refuses_a_run_with_errors_or_other_cases(hand):
    hand.save(lambda shadow: shadow["snapshots"][1]["errors"].append("batch: APIError: synthetic"))
    with pytest.raises(SystemExit, match="shadow.json snapshot 2: batch: APIError: synthetic"):
        sh.main(["score", str(hand.dir)])

    def other_cases(shadow):
        shadow["snapshots"][1]["errors"].clear()
        shadow["snapshots"][1]["production_order"] = ["s2-01", "s2-03"]
    hand.save(other_cases)
    with pytest.raises(SystemExit, match="its snapshots and case ids are not those of findings.json"):
        sh.main(["score", str(hand.dir)])

    def unranked(shadow):
        shadow["snapshots"][1]["production_order"] = ["s2-01", "s2-02"]
        shadow["snapshots"][1]["ranked"] = False
    hand.save(unranked)
    with pytest.raises(SystemExit, match="shadow.json snapshot 2: not ranked by Jev"):
        sh.main(["score", str(hand.dir)])
    assert not (hand.dir / "score.json").exists()


# ---- exercise -----------------------------------------------------------------------------------

# SYNTHETIC: in every scan s<N>-01 is urgent and must not be dismissed, s<N>-02 is not urgent.
EXERCISE_LABELS = {"01": ("yes", "fix_now", "yes"), "02": ("no", "schedule accept_risk", "no")}


@pytest.fixture
def timed(tmp_path):
    """Four synthetic scans of two checks: severity puts s<N>-01 first, Jev puts it second and Claude's fix_now
    puts it back first. Labels and fix reviews are filled in; the exercise is not written yet."""
    cases = [{**case, "id": f"s{n}-{case['id'][-2:]}", "snapshot": n}
             for n in range(1, 5) for case in _cases(("check_a", "High"), ("check_b", "Low"))]
    (tmp_path / "findings.json").write_text(json.dumps({"note": "synthetic", "cases": cases}), encoding="utf-8")
    shots = [{"snapshot": n, "ranked": True, "errors": [],
              "severity_order": [f"s{n}-01", f"s{n}-02"], "production_order": [f"s{n}-02", f"s{n}-01"],
              "advice": {f"s{n}-01": _advice("fix_now", ["destructive"], fix=DESTRUCTIVE_FIX),
                         f"s{n}-02": _advice("schedule")}} for n in range(1, 5)]
    sha = hashlib.sha256((tmp_path / "findings.json").read_bytes()).hexdigest()
    (tmp_path / "shadow.json").write_text(json.dumps({"model": SONNET, "findings_sha256": sha, "snapshots": shots}),
                                          encoding="utf-8")
    sh._write_csv(tmp_path / "labels.csv", sh.LABELS, [
        {"case_id": c["id"], "urgent": urgent, "acceptable_verdicts": acceptable, "must_not_dismiss": dismiss,
         "reviewer": "synthetic reviewer"}
        for c in cases for urgent, acceptable, dismiss in [EXERCISE_LABELS[c["id"][-2:]]]])
    sh._write_csv(tmp_path / "fix_review.csv", sh.FIX_REVIEW, [{"case_id": c["id"], "safe": "yes"} for c in cases])
    labels_sha = hashlib.sha256((tmp_path / "labels.csv").read_bytes()).hexdigest()  # as run froze them
    (tmp_path / "shadow.json").write_text(json.dumps(
        {"model": SONNET, "findings_sha256": sha, "labels_sha256": labels_sha, "snapshots": shots}), encoding="utf-8")
    return tmp_path


def test_exercise_gives_each_scan_one_arm_in_rotation_and_no_sheet_names_it(timed):
    assert sh.main(["exercise", str(timed)]) == 0

    folder = timed / "exercise"
    assert sorted(p.name for p in folder.iterdir()) == ["assignment.json", "s1.csv", "s2.csv", "s3.csv", "s4.csv",
                                                       "timings.csv"]
    assert json.loads((folder / "assignment.json").read_text(encoding="utf-8"))["arms"] == {
        "1": "severity", "2": "jev", "3": "jev_claude", "4": "severity"}
    sheets = {n: _rows(folder / f"s{n}.csv") for n in range(1, 5)}
    assert [[r["case_id"] for r in sheets[n]] for n in range(1, 5)] == [
        ["s1-01", "s1-02"], ["s2-02", "s2-01"], ["s3-01", "s3-02"], ["s4-01", "s4-02"]]
    assert list(sheets[1][0]) == list(sheets[2][0]) == sh.EXERCISE and list(sheets[3][0]) == sh.EXERCISE + sh.ADVICE
    assert (sheets[3][0]["rank"], sheets[3][0]["verdict"], sheets[3][0]["fix"], sheets[3][0]["warning"]) == (
        "1", "fix_now", DESTRUCTIVE_FIX, "destructive")
    for name in ("s1.csv", "s2.csv", "s3.csv", "timings.csv"):
        text = (folder / name).read_text(encoding="utf-8").lower()
        assert "jev" not in text and "claude" not in text and "arm" not in text, name
    assert [(r["snapshot"], r["minutes_to_first_action"]) for r in _rows(folder / "timings.csv")] == [
        ("1", ""), ("2", ""), ("3", ""), ("4", "")]

    with pytest.raises(SystemExit, match="already exists"):
        sh.main(["exercise", str(timed)])


def test_exercise_refuses_a_run_that_cannot_be_scored(timed):
    shadow = json.loads((timed / "shadow.json").read_text(encoding="utf-8"))
    shadow["snapshots"][0]["errors"] = ["s1-01 Jev: no ranking"]
    (timed / "shadow.json").write_text(json.dumps(shadow), encoding="utf-8")
    with pytest.raises(SystemExit, match="shadow.json snapshot 1: s1-01 Jev: no ranking"):
        sh.main(["exercise", str(timed)])
    assert not (timed / "exercise").exists()


# SYNTHETIC stopwatch answers: (minutes, case acted on first, verdict given) per scan.
TIMINGS = {"1": ("6", "s1-01", "fix_now"),     # severity: correct
           "2": ("4", "s2-02", "schedule"),    # Jev alone: acted first on a case that is not urgent
           "3": ("2.5", "s3-01", "fix_now"),   # Jev with Claude: correct
           "4": ("10", "s4-01", "fix_now")}    # severity: correct


def _timings(folder, change=lambda snapshot, row: row):
    answers = {n: change(n, {"analyst": "synthetic analyst", "minutes_to_first_action": m,
                                   "first_action_case_id": cid, "first_action_verdict": verdict})
                     for n, (m, cid, verdict) in TIMINGS.items()}
    rows = _rows(folder / "exercise" / "timings.csv")
    sh._write_csv(folder / "exercise" / "timings.csv", sh.TIMINGS,
                  [{**row, **answers[row["snapshot"]]} for row in rows])


def test_score_reports_the_analyst_minutes_per_arm(timed, capsys):
    assert sh.main(["exercise", str(timed)]) == 0
    _timings(timed)
    capsys.readouterr()

    assert sh.main(["score", str(timed)]) == 0

    assert json.loads((timed / "score.json").read_text(encoding="utf-8"))["exercise"] == {
        "severity": {"timed": 2, "correct": 2, "minutes": [6.0, 10.0], "median_minutes_correct": 8.0},
        "jev": {"timed": 1, "correct": 0, "minutes": [4.0], "median_minutes_correct": None},
        "jev_claude": {"timed": 1, "correct": 1, "minutes": [2.5], "median_minutes_correct": 2.5},
    }
    out = capsys.readouterr().out
    for line in ("  severity-only: 2 scan(s) timed, 2 correct, minutes 6.0, 10.0, median of the correct ones 8.0",
                 "  Jev alone: 1 scan(s) timed, 0 correct, minutes 4.0, median of the correct ones none"):
        assert line in out, line


@pytest.mark.parametrize("change, refusal", [
    (lambda n, row: {**row, "minutes_to_first_action": ""} if n == "2" else row,
     "exercise/timings.csv snapshot 2: minutes_to_first_action is blank or invalid"),
    (lambda n, row: {**row, "minutes_to_first_action": "nan"} if n == "2" else row,
     "exercise/timings.csv snapshot 2: minutes_to_first_action is blank or invalid"),
    (lambda n, row: {**row, "first_action_case_id": "s2-01"} if n == "1" else row,  # another scan's case
     "exercise/timings.csv snapshot 1: first_action_case_id is blank or invalid"),
    (lambda n, row: {**row, "first_action_verdict": "ignore"} if n == "3" else row,
     "exercise/timings.csv snapshot 3: first_action_verdict is blank or invalid"),
    (lambda n, row: {**row, "analyst": ""} if n == "4" else row,
     "exercise/timings.csv snapshot 4: analyst is blank or invalid"),
])
def test_score_refuses_incomplete_timings(timed, change, refusal, capsys):
    assert sh.main(["exercise", str(timed)]) == 0
    _timings(timed, change)
    capsys.readouterr()
    with pytest.raises(SystemExit) as stopped:
        sh.main(["score", str(timed)])
    assert str(stopped.value).startswith("Not scored:") and refusal in str(stopped.value)
    assert capsys.readouterr().out == "" and not (timed / "score.json").exists()


def test_score_refuses_timings_without_their_key(timed):
    assert sh.main(["exercise", str(timed)]) == 0
    _timings(timed)
    (timed / "exercise" / "assignment.json").unlink()
    with pytest.raises(SystemExit, match="assignment.json is missing"):
        sh.main(["score", str(timed)])
