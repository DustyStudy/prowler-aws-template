"""Tests for scripts/triage_findings.py. Jev is replaced by a stub, so nothing here calls the network."""

import importlib.util
import json
import pathlib
import sys
import threading
import time
import types

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "triage_findings.py"
spec = importlib.util.spec_from_file_location("triage_findings", SCRIPT)
tf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tf)

ACCT_A, ACCT_B = "111111111111", "222222222222"


def _finding(account, code, resource, status_code="FAIL", severity="Medium", status="New"):
    return {
        "status_code": status_code,
        "status": status,
        "severity": severity,
        "status_detail": f"Bucket {resource} in account {account} is public.",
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


def test_first_run_counts_every_active_failure_as_new(tmp_path):
    _write(
        tmp_path,
        ACCT_A,
        [
            _finding(ACCT_A, "s3_public", "one"),
            _finding(ACCT_A, "s3_public", "two"),
            _finding(ACCT_A, "s3_muted", "three", status="Suppressed"),
            _finding(ACCT_A, "s3_ok", "four", status_code="PASS"),
        ],
    )

    seen, groups = tf.find_new(tmp_path, None)

    assert [(g["check"], g["count"], g["accounts"]) for g in groups] == [("s3_public", 2, [ACCT_A])]
    assert len(seen[ACCT_A]) == 2


def test_only_findings_missing_from_the_previous_list_are_new(tmp_path):
    old = _finding(ACCT_A, "s3_public", "one")
    _write(tmp_path, ACCT_A, [old])
    previous, _ = tf.find_new(tmp_path, None)
    previous[ACCT_B] = ["carried-forward"]  # not scanned in the second run

    _write(tmp_path, ACCT_A, [old, _finding(ACCT_A, "iam_admin", "role")])
    seen, groups = tf.find_new(tmp_path, previous)

    assert [g["check"] for g in groups] == ["iam_admin"]
    assert seen[ACCT_B] == ["carried-forward"]
    assert len(seen[ACCT_A]) == 2


def test_account_with_everything_fixed_gets_an_empty_list(tmp_path):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, "s3_ok", "one", status_code="PASS")])

    seen, groups = tf.find_new(tmp_path, {ACCT_A: ["stale"]})

    assert seen == {ACCT_A: []}
    assert groups == []


def test_empty_report_clears_the_list_and_compliance_files_are_ignored(tmp_path):
    _write(tmp_path, ACCT_A, [])
    (tmp_path / f"prowler-{ACCT_A}" / f"prowler-{ACCT_A}_cis_controls_8.1.ocsf.json").write_text('[{"no": "cloud"}]', encoding="utf-8")

    seen, groups = tf.find_new(tmp_path, {ACCT_A: ["stale"]})

    assert seen == {ACCT_A: []}
    assert groups == []


def test_record_sent_to_jev_has_no_account_id_or_resource_name(tmp_path):
    finding = _finding(ACCT_A, "s3_public", "payroll-bucket")
    finding["risk_details"] = f"arn:aws:s3:::payroll-bucket in {ACCT_A} could be read by anyone."
    _write(tmp_path, ACCT_A, [finding])
    _, groups = tf.find_new(tmp_path, None)

    sent = json.dumps(groups[0]["sample"])

    assert ACCT_A not in sent
    assert "payroll-bucket" not in sent
    assert "<resource>" in sent and "<account>" in sent


def test_rank_orders_by_exposure_and_survives_a_failed_call(tmp_path, capsys):
    _write(
        tmp_path,
        ACCT_A,
        [
            _finding(ACCT_A, "low_exposure", "a", severity="Critical"),
            _finding(ACCT_A, "high_exposure", "b", severity="Low"),
            _finding(ACCT_A, "jev_down", "c", severity="High"),
        ],
    )
    _, groups = tf.find_new(tmp_path, None)

    def ask(state):
        if state["check"] == "jev_down":
            raise OSError("timed out")
        return {"exposure": 1.9 if state["check"] == "high_exposure" else 0.1, "paid": 0.2}

    assert tf.rank(groups, ask) is True
    assert [g["check"] for g in groups] == ["high_exposure", "low_exposure", "jev_down"]
    assert groups[2]["exposure"] is None
    assert "jev_down" in capsys.readouterr().err


def test_a_hanging_jev_is_bounded_and_the_answers_that_came_are_kept(tmp_path, monkeypatch, capsys):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, f"check_{i:02d}", f"secret-bucket-{i}") for i in range(60)])
    _, groups = tf.find_new(tmp_path, None)
    lock, running, peak, release = threading.Lock(), [0], [0], threading.Event()
    hung = ["check_03", "check_41"]

    def ask(state):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        if state["check"] in hung:
            release.wait(30)  # a request that hangs
        with lock:
            running[0] -= 1
        return {"exposure": 1.0, "paid": 0.1}

    monkeypatch.setattr(tf, "JEV_DEADLINE", 1)
    started = time.monotonic()
    assert tf.rank(groups, ask) is True
    waited = time.monotonic() - started
    release.set()
    time.sleep(0.2)  # the late answers arrive, and must change nothing

    assert waited < 5  # returned at the deadline, not when the hung requests did
    assert 1 < peak[0] <= tf.JEV_WORKERS
    assert [g["check"] for g in groups if g["exposure"] is None] == hung == [g["check"] for g in groups[-2:]]
    assert all(g["paid"] is None for g in groups[-2:]) and all(g["paid"] == 0.1 for g in groups[:-2])
    out = capsys.readouterr()
    assert "Jev did not answer 2 of 60 checks in 1 s" in out.err
    assert "::warning::Jev did not answer 2 of 60 checks in 1 s" in out.out
    assert "check_" not in out.out  # the annotation carries counts, no finding text


def test_a_complete_ranking_prints_no_warning(tmp_path, capsys):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, "a", "x"), _finding(ACCT_A, "b", "y")])
    _, groups = tf.find_new(tmp_path, None)
    assert tf.rank(groups, lambda state: {"exposure": 1.0, "paid": 0.1}) is True
    assert capsys.readouterr() == ("", "")


def test_without_a_key_new_findings_are_listed_by_severity(tmp_path, monkeypatch):
    reports, out = tmp_path / "reports", tmp_path / "out"
    _write(reports, ACCT_A, [_finding(ACCT_A, "low_one", "a", severity="Low"), _finding(ACCT_A, "crit_one", "b", severity="Critical")])
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(sys, "argv", ["triage_findings.py", str(reports), str(tmp_path / "missing.json"), str(out)])

    tf.main()

    triage = json.loads((out / "triage.json").read_text(encoding="utf-8"))
    assert (triage["baseline"], triage["ranked"], triage["advised"]) == (False, False, False)
    assert [g["check"] for g in triage["groups"]] == ["crit_one", "low_one"]
    assert "sample" not in triage["groups"][0]
    assert list(json.loads((out / "seen-findings.json").read_text(encoding="utf-8"))) == [ACCT_A]


def _groups(tmp_path, n):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, f"check_{i:02d}", f"secret-bucket-{i}") for i in range(n)])
    _, groups = tf.find_new(tmp_path, None)
    tf.rank(groups)
    return groups


def test_claude_gets_only_the_top_checks_masked_and_advice_lands_on_the_right_group(tmp_path):
    groups = _groups(tmp_path, 12)
    sent = []

    def ask(records):
        if len(records) == 1:  # the checks the batch reply left out are asked again singly
            return []
        sent.extend(records)
        return [
            {"check": "check_03", "verdict": "fix_now", "reason": "Public.", "fix": "aws s3api ... <resource>"},
            {"check": "check_11", "verdict": "fix_now", "reason": "Not sent.", "fix": "x"},  # outside the top 10
            {"check": "check_04", "verdict": "panic", "reason": "Bad verdict.", "fix": "x"},
            {"check": "check_05", "verdict": "schedule", "reason": None, "fix": "x"},
        ]

    assert tf.advise(groups, ask) is True

    assert [r["check"] for r in sent] == [f"check_{i:02d}" for i in range(10)]
    payload = json.dumps(sent)
    assert ACCT_A not in payload and "secret-bucket" not in payload and "accounts" not in payload
    by_check = {g["check"]: g["claude"] for g in groups}
    assert by_check["check_03"] == {"verdict": "fix_now", "reason": "Public.", "fix": "aws s3api ... <resource>",
                                    "risky": []}
    assert by_check["check_11"] is None and by_check["check_04"] is None and by_check["check_05"] is None


def test_missing_sdk_leaves_no_advice(tmp_path, monkeypatch, capsys):
    groups = _groups(tmp_path, 2)
    monkeypatch.setitem(sys.modules, "anthropic", None)  # import anthropic raises ImportError

    assert tf.advise(groups, lambda records: tf.ask_claude(records, "key")) is False
    assert all(g["claude"] is None for g in groups)
    assert "Claude failed" in capsys.readouterr().err


def test_failed_claude_call_leaves_no_advice(tmp_path, capsys):
    groups = _groups(tmp_path, 2)

    calls = []

    def ask(records):
        calls.append(records)
        raise ValueError("Claude stopped with max_tokens")

    assert tf.advise(groups, ask) is False
    assert all(g["claude"] is None and g["declined"] is False and g["unanswered"] is False for g in groups)
    assert "max_tokens" in capsys.readouterr().err
    assert len(calls) == 1  # a failed request is not asked again, and the email stays as it was
    assert tf.advise(groups, lambda records: {"advice": "not a list"}) is False
    assert tf.advise(groups, None) is False


# ---- refusal isolation --------------------------------------------------------------------------

def _advice(check, fix="aws example update --resource-id <resource>"):
    return {"check": check, "verdict": "schedule", "reason": "Because.", "fix": fix}


def _refusing(poisoned, calls=None):
    """An ask() that refuses any request holding the poisoned check, as Claude did in the eval."""
    def ask(records):
        if calls is not None:
            calls.append([r["check"] for r in records])
        if any(r["check"] == poisoned for r in records):
            raise tf.Refused("Claude stopped with refusal")
        return [_advice(r["check"]) for r in records]
    return ask


def test_a_refused_batch_is_asked_singly_and_only_the_poisoned_record_loses_its_advice(tmp_path, capsys):
    groups, calls = _groups(tmp_path, 12), []

    assert tf.advise(groups, _refusing("check_04", calls)) is True

    assert calls[0] == [f"check_{i:02d}" for i in range(10)]
    assert sorted(calls[1:]) == [[f"check_{i:02d}"] for i in range(10)]  # 11 requests, never more
    assert [g["check"] for g in groups if g["claude"]] == [f"check_{i:02d}" for i in range(10) if i != 4]
    assert [g["check"] for g in groups if g["declined"]] == ["check_04"]
    assert "refused the batch of 10" in capsys.readouterr().err


def test_single_requests_use_ask_one_and_send_the_same_records(tmp_path):
    groups, batch, singles = _groups(tmp_path, 3), [], []

    def ask(records):
        batch.append(records)
        raise tf.Refused("Claude stopped with refusal")

    def ask_one(records):
        singles.append(records)
        return [_advice(records[0]["check"])]

    assert tf.advise(groups, ask, ask_one) is True
    assert len(batch) == 1 and sorted(singles, key=str) == sorted(([r] for r in batch[0]), key=str)
    assert all(g["claude"] and not g["declined"] for g in groups)


def test_a_single_reply_cannot_give_advice_for_another_check(tmp_path):
    groups = _groups(tmp_path, 3)

    def ask(records):
        if len(records) > 1:
            raise tf.Refused("Claude stopped with refusal")
        if records[0]["check"] == "check_01":  # answers for its neighbours as well as itself
            return [_advice("check_01"), {**_advice("check_00"), "verdict": "accept_risk"}, _advice("check_02")]
        return [_advice(records[0]["check"])] if records[0]["check"] == "check_00" else []

    tf.advise(groups, ask)

    by_check = {g["check"]: g["claude"] for g in groups}
    assert by_check["check_00"]["verdict"] == by_check["check_01"]["verdict"] == "schedule"
    assert by_check["check_02"] is None and not groups[2]["declined"]  # left out, not refused


def test_a_single_request_that_fails_is_not_marked_declined(tmp_path, capsys):
    groups = _groups(tmp_path, 3)

    def ask(records):
        if len(records) > 1 or records[0]["check"] == "check_02":
            raise tf.Refused("Claude stopped with refusal")
        if records[0]["check"] == "check_01":
            raise TimeoutError("timed out")
        return [_advice(records[0]["check"])]

    assert tf.advise(groups, ask) is True
    assert [(g["check"], bool(g["claude"]), g["declined"]) for g in groups] == [
        ("check_00", True, False), ("check_01", False, False), ("check_02", False, True)]
    assert "Claude failed for check_01: timed out" in capsys.readouterr().err


def test_a_refused_batch_of_one_is_marked_without_a_second_request(tmp_path):
    groups, calls = _groups(tmp_path, 1), []

    assert tf.advise(groups, _refusing("check_00", calls)) is False
    assert calls == [["check_00"]] and groups[0]["declined"] is True


def test_single_requests_are_bounded_in_number_at_once_and_in_time(tmp_path, monkeypatch):
    groups = _groups(tmp_path, 10)
    lock, running, peak, release = threading.Lock(), [0], [0], threading.Event()

    def ask(records):
        if len(records) > 1:
            raise tf.Refused("Claude stopped with refusal")
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        if records[0]["check"] == "check_07":
            release.wait(30)  # a request that hangs
        time.sleep(0.02)
        with lock:
            running[0] -= 1
        return [_advice(records[0]["check"])]

    monkeypatch.setattr(tf, "SINGLE_DEADLINE", 1)
    started = time.monotonic()
    assert tf.advise(groups, ask) is True
    waited = time.monotonic() - started
    release.set()

    assert waited < 5  # returned at the deadline, not when the hung request did
    assert 1 < peak[0] <= tf.SINGLE_WORKERS
    assert [g["check"] for g in groups if not g["claude"]] == ["check_07"]
    assert not any(g["declined"] for g in groups)


def test_a_hanging_batch_request_is_bounded_and_marks_no_group(tmp_path, monkeypatch, capsys):
    groups = _groups(tmp_path, 3)
    release, calls = threading.Event(), []

    def ask(records):
        calls.append(len(records))
        release.wait(30)  # a request that hangs
        return [_advice(r["check"]) for r in records]

    monkeypatch.setattr(tf, "BATCH_DEADLINE", 0.5)
    started = time.monotonic()
    assert tf.advise(groups, ask) is False
    waited = time.monotonic() - started
    release.set()
    time.sleep(0.2)  # the late reply arrives, and must change nothing

    assert waited < 5 and calls == [3]  # no single requests after a batch that timed out
    assert all(g["claude"] is None and g["declined"] is False and g["unanswered"] is False for g in groups)
    out = capsys.readouterr()
    assert "Claude failed: no reply in 0.5 s" in out.err
    assert out.out == ("::warning::Claude did not reply to the batch of 3 checks in 0.5 s; "
                       "the new findings carry no advice\n")


def test_worst_case_added_time_fits_the_job(monkeypatch):
    waves = -(-tf.MAX_ADVISED // tf.SINGLE_WORKERS)
    assert tf.SINGLE == {"timeout": 30, "max_retries": 0}
    assert waves * tf.SINGLE["timeout"] <= tf.SINGLE_DEADLINE <= 90
    assert 2 * 120 < tf.BATCH_DEADLINE  # the batch's two attempts
    # Jev, then the batch, then the singles: of the job's 10 minutes, two are left for setup and uploads.
    workflow = (SCRIPT.parent.parent / ".github" / "workflows" / "prowler-scan.yml").read_text(encoding="utf-8")
    assert "timeout-minutes: 10\n" in workflow.split("\n  triage:\n")[1].split("steps:")[0]
    assert tf.JEV_DEADLINE + tf.BATCH_DEADLINE + tf.SINGLE_DEADLINE <= 10 * 60 - 120

    # The single request is the batch request with a short timeout and no SDK retry.
    clients, requests = [], []
    response = types.SimpleNamespace(stop_reason="end_turn", content=[types.SimpleNamespace(type="text", text="{}")])
    messages = types.SimpleNamespace(create=lambda **kwargs: requests.append(kwargs) or response)
    fake = types.SimpleNamespace(
        Anthropic=lambda **kwargs: clients.append(kwargs) or types.SimpleNamespace(
            beta=types.SimpleNamespace(messages=messages)))
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    tf.claude_call([{"check": "a"}], "key")
    tf.claude_call([{"check": "a"}], "key", **tf.SINGLE)
    assert clients == [{"api_key": "key", "timeout": 120, "max_retries": 1},
                       {"api_key": "key", "timeout": 30, "max_retries": 0}]
    assert requests[0] == requests[1]


# ---- short replies ------------------------------------------------------------------------------

def _short(answered, single=lambda record: [_advice(record["check"], "single")], calls=None):
    """An ask() whose batch reply holds advice for the answered checks only; single(record) answers alone."""
    def ask(records):
        if calls is not None:
            calls.append([r["check"] for r in records])
        if len(records) == 1:
            return single(records[0])
        return [_advice(r["check"], "batch") for r in records if r["check"] in answered]
    return ask


def test_checks_a_batch_reply_leaves_out_are_asked_singly_once(tmp_path, capsys):
    groups, calls = _groups(tmp_path, 12), []

    assert tf.advise(groups, _short({"check_02", "check_06"}, calls=calls)) is True

    assert len(calls[0]) == 10
    assert sorted(calls[1:]) == [[f"check_{i:02d}"] for i in range(10) if i not in (2, 6)]
    # Advice the batch gave is kept; the rest comes from the single requests.
    assert [(g["claude"] or {}).get("fix") for g in groups] == [
        "batch" if i in (2, 6) else "single" for i in range(10)] + [None, None]
    assert not any(g["declined"] or g["unanswered"] for g in groups)
    assert "Claude answered 2 of 10" in capsys.readouterr().err


def test_a_complete_batch_reply_makes_no_other_request(tmp_path):
    groups, calls = _groups(tmp_path, 12), []

    assert tf.advise(groups, _short({f"check_{i:02d}" for i in range(10)}, calls=calls)) is True
    assert len(calls) == 1 and not any(g["unanswered"] for g in groups)


def test_a_malformed_item_is_asked_again_and_a_single_reply_only_counts_for_its_own_check(tmp_path):
    groups, calls = _groups(tmp_path, 3), []

    def ask(records):
        calls.append([r["check"] for r in records])
        if len(records) == 1:  # answers for its neighbours as well as itself
            return [{**_advice(f"check_{i:02d}"), "verdict": "accept_risk"} for i in range(3)]
        return [_advice("check_00"), {**_advice("check_01"), "verdict": "panic"}, {"check": "check_02"}]

    def ask_one(records):
        return [_advice("check_00")] if records[0]["check"] == "check_02" else ask(records)

    assert tf.advise(groups, ask, ask_one) is True

    assert calls == [["check_00", "check_01", "check_02"], ["check_01"]]
    assert [(g["claude"] or {}).get("verdict") for g in groups] == ["schedule", "accept_risk", None]
    assert [g["unanswered"] for g in groups] == [False, False, True]


def test_an_item_whose_check_is_not_a_string_is_dropped_in_a_batch_and_in_a_single_reply(tmp_path):
    groups, calls = _groups(tmp_path, 3), []

    def ask(records):
        calls.append([r["check"] for r in records])
        if len(records) > 1:
            return [{**_advice("check_00"), "check": []}, {**_advice("check_01"), "check": {}}, _advice("check_02")]
        return [{**_advice("x"), "check": ["check_00"]}, {**_advice("x"), "check": None}, {**_advice("x"), "check": 1}]

    assert tf.advise(groups, ask) is True

    assert sorted(calls[1:]) == [["check_00"], ["check_01"]]  # dropped as malformed, so asked singly
    assert [bool(g["claude"]) for g in groups] == [False, False, True]
    assert [g["unanswered"] for g in groups] == [True, True, False]


def test_checks_still_without_advice_are_marked_and_the_ones_never_sent_are_not(tmp_path, capsys):
    groups = _groups(tmp_path, 12)

    def single(record):
        if record["check"] == "check_01":
            raise tf.Refused("Claude stopped with refusal")
        if record["check"] == "check_02":
            raise TimeoutError("timed out")
        return []

    assert tf.advise(groups, _short({"check_00"}, single)) is True

    assert [g["check"] for g in groups if g["declined"]] == ["check_01"]
    assert [g["check"] for g in groups if g["unanswered"]] == [f"check_{i:02d}" for i in range(2, 10)]
    assert "Claude failed for check_02: timed out" in capsys.readouterr().err


def test_an_empty_reply_is_asked_singly_also_for_one_check(tmp_path):
    for n in (1, 3):
        groups, calls = _groups(tmp_path, n), []

        assert tf.advise(groups, _short(set(), lambda record: [], calls)) is False
        assert len(calls) == 1 + n and all(g["unanswered"] for g in groups)


def test_refusal_is_told_apart_from_other_stops():
    def stopped(reason):
        return types.SimpleNamespace(stop_reason=reason, content=[])

    with pytest.raises(tf.Refused):
        tf.parse_advice(stopped("refusal"))
    with pytest.raises(ValueError) as caught:
        tf.parse_advice(stopped("max_tokens"))
    assert not isinstance(caught.value, tf.Refused)


def test_main_writes_declined_and_risky_for_the_email(tmp_path, monkeypatch):
    reports, out = tmp_path / "reports", tmp_path / "out"
    _write(reports, ACCT_A, [_finding(ACCT_A, f"check_{i:02d}", f"bucket-{i}") for i in range(3)])
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "key")
    monkeypatch.setattr(sys, "argv", ["triage_findings.py", str(reports), str(tmp_path / "missing.json"), str(out)])
    used = []

    def claude_call(records, api_key, **kwargs):
        used.append(kwargs)
        refuse = len(records) > 1 or records[0]["check"] == "check_01"
        text = json.dumps({"advice": [_advice(r["check"], "aws s3api delete-bucket-policy --bucket <resource>")
                                      for r in records]})
        return types.SimpleNamespace(stop_reason="refusal" if refuse else "end_turn",
                                     content=[types.SimpleNamespace(type="text", text=text)])

    monkeypatch.setattr(tf, "claude_call", claude_call)
    tf.main()

    triage = json.loads((out / "triage.json").read_text(encoding="utf-8"))
    assert triage["advised"] is True
    assert [(g["declined"], g["unanswered"], (g["claude"] or {}).get("risky")) for g in triage["groups"]] == [
        (False, False, ["destructive"]), (True, False, None), (False, False, ["destructive"])]
    assert used[0] == {} and used[1:] == [tf.SINGLE] * 3


# ---- risky fixes --------------------------------------------------------------------------------

REVOKE = "aws ec2 revoke-security-group-ingress --group-id <resource> --port 22 --cidr 0.0.0.0/0"
AUTHORIZE = "aws ec2 authorize-security-group-ingress --group-id <resource> --port 22 --cidr 0.0.0.0/0"
LIST_ADMIN = ("aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess "
              "--entity-filter Role")
GET_ADMIN = ("aws iam get-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess "
             "--query Policy.Arn --output text")
DENY = '{"Effect": "Deny", "Principal": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}'
ALLOW = '{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject"}'


@pytest.mark.parametrize("fix, expected", [
    ("aws s3api delete-bucket-policy --bucket <resource>", ["destructive"]),
    ("aws iam detach-role-policy --role-name <resource> "
     "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess", ["destructive"]),  # detach excuses opens_access
    ("aws iam delete-login-profile --user-name <resource>", ["destructive"]),
    ("aws logs delete-log-stream --log-group-name <resource> --log-stream-name <resource>", ["destructive"]),
    ("aws s3 rb s3://<resource> --force", ["destructive"]),
    ("aws s3 rb s3://<resource>", ["destructive"]),
    ("aws s3 rm s3://<resource> --recursive", ["destructive"]),
    ("aws s3 rm s3://<resource>/key", ["destructive"]),
    ("aws s3 sync . s3://<resource> --delete", ["destructive"]),
    ("aws s3 sync . s3://<resource>", []),
    ("aws s3 ls s3://<resource>", []),
    ("aws s3 cp file s3://<resource>/rm", []),
    ("aws s3 cp s3://<resource>/a s3://<resource>/rb.txt", []),
    ("aws kms schedule-key-deletion --key-id <resource>", ["destructive"]),
    ("aws ec2 terminate-instances --instance-ids <resource>", ["destructive"]),
    ("aws ec2 authorize-security-group-ingress --group-id <resource> --port 22 --cidr 0.0.0.0/0", ["opens_access"]),
    ("aws iam attach-user-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", ["opens_access"]),
    ('{"Effect": "Allow", "Principal": {"AWS": "*"}}', ["opens_access"]),
    ("aws ec2 revoke-security-group-ingress --group-id <resource> --port 22 --cidr 0.0.0.0/0", []),
    ('{"Effect": "Deny", "Principal": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}', []),
    ("aws s3api put-public-access-block --bucket <resource> --public-access-block-configuration x", []),
    ("aws iam update-account-password-policy --minimum-password-length 14", []),
    ('resource "aws_s3_bucket" "b" { force_destroy = false }', []),
    ("ebs_block_device { delete_on_termination = true }", []),
    ("aws kms enable-key-rotation --key-id <resource>", []),
    # a closing word excuses an opening pattern only in its own command or policy statement
    (f"{REVOKE} && {AUTHORIZE}", ["opens_access"]),
    (f"{REVOKE}\n{AUTHORIZE}", ["opens_access"]),
    (f"{REVOKE}; {AUTHORIZE}", ["opens_access"]),
    (f"{REVOKE} | {AUTHORIZE}", ["opens_access"]),
    (f"{REVOKE} {AUTHORIZE}", ["opens_access"]),  # no separator: the second aws starts a command
    (f"{AUTHORIZE} && {REVOKE}", ["opens_access"]),
    (f"Revoke the SSH rule. Then allow 0.0.0.0/0 on port 443.\n{REVOKE}", ["opens_access"]),
    (f"{REVOKE}\n{REVOKE.replace('22', '3389')}", []),
    ("aws ec2 revoke-security-group-ingress --group-id <resource> \\\n  --port 22 \\\n  --cidr 0.0.0.0/0", []),
    ("aws ec2 revoke-security-group-ingress --group-id <resource> `\r\n  --cidr 0.0.0.0/0", []),
    ("aws ec2 describe-security-groups \\\n  --group-ids <resource>\naws ec2 authorize-security-group-ingress \\\n"
     "  --group-id <resource> --cidr ::/0", ["opens_access"]),
    ("aws iam detach-user-policy --user-name <resource> --policy-arn <resource> && aws iam attach-role-policy "
     "--role-name <resource> --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
     ["destructive", "opens_access"]),
    (f'{{"Statement": [{DENY}, {ALLOW}]}}', ["opens_access"]),
    (f'{{"Statement": [{ALLOW}, {DENY}]}}', ["opens_access"]),
    (f'{{"Statement": [{DENY}, {DENY}]}}', []),
    (json.dumps({"Statement": [json.loads(DENY), json.loads(ALLOW)]}, indent=2), ["opens_access"]),
    (json.dumps({"Statement": [json.loads(DENY)]}, indent=2), []),
    ('{"Effect": "Allow", "Principal": "*", "Action": "s3:DeleteObject"}', ["destructive", "opens_access"]),
    ('"Effect": "Deny", "Principal": "*"', ["opens_access"]),  # no statement around it to judge
    ('{"Effect": "Deny", "Principal": "*"', ["opens_access"]),  # unclosed
    # only the command's own operation excuses, not a word in an argument, a comment or prose
    (AUTHORIZE + ' --description "remove later"', ["destructive", "opens_access"]),
    (AUTHORIZE + "  # revoke next week", ["opens_access"]),
    ("Revoke the 0.0.0.0/0 rule on port 22", ["opens_access"]),
    (REVOKE.replace("aws ", "aws --profile audit --region us-gov-west-1 --no-verify-ssl "), []),
    (AUTHORIZE.replace("aws ", "aws --profile delete-me "), ["destructive", "opens_access"]),
    ("aws ec2 delete-security-group --group-id <resource>  # was open to 0.0.0.0/0", ["destructive"]),
    # a read-only command (list-, get-, describe-) that only names an opening in an option value is excused
    (LIST_ADMIN, []),
    (f"`{LIST_ADMIN}`", []),  # markdown inline code
    (f"```\n{LIST_ADMIN}\n```", []),  # a fence around the whole fix
    (f"```bash\n{LIST_ADMIN}\n{REVOKE}\n```\n", []),
    (f"{LIST_ADMIN} && {REVOKE}", []),
    ("aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0", []),
    ("aws ec2 describe-security-groups --no-paginate --filters=Name=ip-permission.ipv6-cidr,Values=::/0", []),
    ("aws iam get-policy --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", []),
    (LIST_ADMIN.replace("aws ", "aws --profile audit --region us-gov-west-1 --no-verify-ssl "), []),
    (f"{LIST_ADMIN}\n{REVOKE}", []),
    # ... only when the whole fix reads or closes: a pipe, a substitution, a redirection, a comment, prose or
    # another kind of command anywhere puts every command back under the closing rule alone
    (f"aws iam attach-role-policy --role-name example --policy-arn $({GET_ADMIN})", ["opens_access"]),
    (f"{GET_ADMIN} | xargs -I{{}} aws iam attach-role-policy --role-name r --policy-arn {{}}", ["opens_access"]),
    (f'ARN=$({GET_ADMIN})\naws iam attach-role-policy --role-name r --policy-arn "$ARN"', ["opens_access"]),
    (f"ARN=`{GET_ADMIN}`\naws iam attach-role-policy --role-name r --policy-arn $ARN", ["opens_access"]),
    ("for r in $(aws iam list-roles --query Roles[].RoleName --output text); do aws iam attach-role-policy "
     "--role-name $r --policy-arn arn:aws:iam::aws:policy/AdministratorAccess; done", ["opens_access"]),
    (f"for a in $({GET_ADMIN}); do aws iam attach-role-policy --role-name r --policy-arn $a; done",
     ["opens_access"]),
    (f"{GET_ADMIN} | while read a; do aws iam attach-role-policy --role-name r --policy-arn $a; done",
     ["opens_access"]),
    (f"{GET_ADMIN} >arn.txt\nwhile read a; do aws iam attach-role-policy --role-name r --policy-arn $a; done "
     "<arn.txt", ["opens_access"]),
    (f"{GET_ADMIN} --no-paginate >arn.txt", ["opens_access"]),
    (f"aws iam attach-role-policy --role-name r --policy-arn file://<({GET_ADMIN})", ["opens_access"]),
    (f"{GET_ADMIN}\naws iam attach-role-policy --role-name r --policy-arn <resource>", ["opens_access"]),
    (f"{GET_ADMIN}\naws iam create-role --role-name r", ["opens_access"]),
    (f"Check who has it first:\n```\n{LIST_ADMIN}\n```", ["opens_access"]),
    (f"{LIST_ADMIN}\nThen review the roles", ["opens_access"]),
    (f"`{LIST_ADMIN}` and `{REVOKE}`", ["opens_access"]),
    (f"{LIST_ADMIN}\n{REVOKE}  # next week", ["opens_access"]),
    (f"{LIST_ADMIN} && {AUTHORIZE}", ["opens_access"]),
    (f"{LIST_ADMIN}; {AUTHORIZE}", ["opens_access"]),
    (f"{LIST_ADMIN}\n{AUTHORIZE}", ["opens_access"]),
    (f"{LIST_ADMIN} {AUTHORIZE}", ["opens_access"]),
    (f"{AUTHORIZE} && {LIST_ADMIN}", ["opens_access"]),
    ("aws iam list-users --query Users[].UserName --output text | xargs -I{} aws iam attach-user-policy "
     "--user-name {} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess", ["opens_access"]),
    ("aws iam list-users --output text | xargs -I{} sh -c 'attach AdministratorAccess to {}'", ["opens_access"]),
    ("aws iam list-roles # then attach AdministratorAccess", ["opens_access"]),
    (LIST_ADMIN + "  # then attach it", ["opens_access"]),
    ("aws iam list-roles --path-prefix $(aws iam attach-role-policy --role-name <resource> "
     "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess)", ["opens_access"]),
    ("aws ec2 describe-security-groups --group-ids $(terraform apply -var cidr=0.0.0.0/0)", ["opens_access"]),
    ("aws ec2 describe-security-groups --group-ids $(open-sg --cidr 0.0.0.0/0)", ["opens_access"]),
    ("aws ec2 describe-security-groups --group-ids `open-sg --cidr 0.0.0.0/0`", ["opens_access"]),
    ("aws iam list-roles and then attach AdministratorAccess to the role", ["opens_access"]),
    ("aws iam list-roles --max-items 5 then attach AdministratorAccess", ["opens_access"]),
    ("aws iam attach-role-policy --role-name <resource> --policy-arn arn:aws:iam::aws:policy/AdministratorAccess "
     "--query list-x", ["opens_access"]),
    (AUTHORIZE + " --description get-rid-of-this", ["opens_access"]),
    (AUTHORIZE.replace("aws ", "aws --profile list-only "), ["opens_access"]),
    ("aws describe-me authorize-security-group-ingress --cidr 0.0.0.0/0", ["opens_access"]),
    ("aws sts get-federation-token --name <resource> --policy-arns arn=arn:aws:iam::aws:policy/AdministratorAccess",
     ["opens_access"]),  # sts get- operations issue credentials
    ("aws --region us-gov-west-1 sts get-federation-token --policy-arns "
     "arn=arn:aws:iam::aws:policy/AdministratorAccess", ["opens_access"]),
    ("List the entities attached to AdministratorAccess", ["opens_access"]),
    ("Run list-entities-for-policy for AdministratorAccess", ["opens_access"]),
    ("aws s3api put-bucket-policy --bucket <resource> --policy '" + ALLOW + "'", ["opens_access", "overwrites_policy"]),
    ("aws s3api get-bucket-policy --bucket <resource>\n" + ALLOW, ["opens_access"]),  # the statement rule stands
    ("aws iam list-roles --query '" + ALLOW + "'", ["opens_access"]),
    # only the statement's Effect excuses its principal
    ('{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"s3:ExistingObjectTag/status":"Deny"}}}',
     ["opens_access"]),
    ('{"Statement":[{"Effect":"Deny","Principal":"*"},'
     '{"Effect":"Allow","Resource":"arn:aws:s3:::bucket/}","Principal":"*"}]}', ["opens_access"]),  # brace in a string
    ('{"Statement":[{"Effect":"Deny","Resource":"arn:aws:s3:::{bucket","Principal":"*"}]}', []),
    ('{"Effect": "Allow", "Principal": {"AWS": ["*"]}}', ["opens_access"]),
    ('{"Effect": "Deny", "Principal": {"AWS": ["*"]}}', []),
    # Deny counts only as the Effect of the statement itself, not of something inside it or a longer key
    ('{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"s3:ExistingObjectTag/Effect":"Deny"}}}',
     ["opens_access"]),
    ('{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"Effect":"Deny"}}}', ["opens_access"]),
    ('{"Effect":"Allow","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"Effect":"Deny"}}}', ["opens_access"]),
    ('{"Principal":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}},"Effect":"Deny"}', []),
    ('{ Effect = "Allow", Principal = "*", Condition = { StringEquals = { Effect = "Deny" } } }', ["opens_access"]),
    ('{ Effect = "Allow", Principal = "*", Condition = { StringEquals = { "aws:ResourceTag/Effect" = "Deny" } } }',
     ["opens_access"]),
    # everyone anywhere in the principal, not only first
    ('{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:root","*"]}}', ["opens_access"]),
    ('{"Effect":"Deny","Principal":{"AWS":["arn:aws:iam::123456789012:root","*"]}}', []),
    ('{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com","AWS":"*"}}', ["opens_access"]),
    ('{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::123456789012:root"]},"Resource":"*","Action":["*"]}', []),
    ('{"Effect":"Allow","Principal":{"AWS":["arn:aws:s3:::a[*]","arn:aws:iam::<account>:root"]},"Resource":"*"}', []),
    ('{ Effect = "Allow", Principal = { AWS = ["arn:aws:iam::<account>:root", "*"] } }', ["opens_access"]),
    ('{ Effect = "Deny", Principal = { AWS = ["arn:aws:iam::<account>:root", "*"] } }', []),
    ('{\n  Effect = "Allow"\n  Principal = {\n    AWS = [\n      "<resource>",\n      "*",\n    ]\n  }\n}',
     ["opens_access"]),
    ('Principal = { AWS = ["<resource>", "*"] }', ["opens_access"]),  # no statement around it to judge
    ('{"Effect": "Deny", "NotPrincipal": {"AWS": "<resource>"}, "Principal": "*"}', []),
    ('policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject" }] })',
     ["opens_access"]),
    ('policy = jsonencode({\n  Statement = [{\n    Effect = "Allow"\n    Principal = { AWS = "*" }\n  }]\n})',
     ["opens_access"]),
    ('policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = ["*"] } }] })', ["opens_access"]),
    ('policy = jsonencode({\n  Statement = [{\n    Effect = "Deny"\n    Principal = "*"\n  }]\n})', []),
    ('policy = jsonencode({ Statement = [{ Effect = "Deny", Principal = "*" }, '
     '{ Effect = "Allow", Principal = { AWS = "*" } }] })', ["opens_access"]),
    ('resource "aws_iam_role_policy_attachment" "old" {}  # remove this\n'
     'resource "aws_security_group_rule" "new" {\n  type = "ingress"\n  cidr_blocks = ["0.0.0.0/0"]\n}',
     ["destructive", "opens_access"]),
    ('resource "aws_s3_bucket_policy" "b" {\n  policy = <<EOF\n'
     + json.dumps({"Statement": [json.loads(DENY)]}, indent=2) + "\nEOF\n}", ["overwrites_policy"]),
    # explicit openings beyond a CIDR or a managed policy, each with the closing form that must not warn
    ("aws s3api put-bucket-acl --bucket <resource> --acl public-read", ["opens_access"]),
    ("aws s3api put-bucket-acl --bucket <resource> --acl public-read-write", ["opens_access"]),
    ("aws s3api put-object-acl --bucket <resource> --key <resource> --acl=authenticated-read", ["opens_access"]),
    ('resource "aws_s3_bucket_acl" "b" { acl = "public-read" }', ["opens_access"]),
    ("aws s3api put-bucket-acl --bucket <resource> --acl private", []),
    ('resource "aws_s3_bucket_acl" "b" { acl = "private" }', []),
    ("aws s3api put-bucket-acl --bucket <resource> --acl bucket-owner-full-control", []),
    ("aws s3api put-bucket-acl --bucket <resource> "
     "--grant-read uri=http://acs.amazonaws.com/groups/global/AllUsers", ["opens_access"]),
    ("aws s3api put-bucket-acl --bucket <resource> "
     "--grant-write uri=http://acs.amazonaws.com/groups/global/AuthenticatedUsers", ["opens_access"]),
    ("aws s3api put-bucket-acl --bucket <resource> "
     "--grant-write uri=http://acs.amazonaws.com/groups/s3/LogDelivery", []),
    ("aws s3api get-bucket-acl --bucket <resource> "
     "--query Grants[?Grantee.URI=='http://acs.amazonaws.com/groups/global/AllUsers']", []),  # only reads
    ("aws s3api put-public-access-block --bucket <resource> --public-access-block-configuration "
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", []),
    ("aws s3api put-public-access-block --bucket <resource> --public-access-block-configuration "
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=true",
     ["opens_access"]),
    ("aws s3control put-public-access-block --account-id <account> --public-access-block-configuration "
     "'{\"BlockPublicAcls\": true, \"RestrictPublicBuckets\": false}'", ["opens_access"]),
    ('resource "aws_s3_bucket_public_access_block" "b" {\n  block_public_acls = true\n  block_public_policy = true\n'
     "  ignore_public_acls = true\n  restrict_public_buckets = true\n}", []),
    ('resource "aws_s3_bucket_public_access_block" "b" {\n  block_public_acls = true\n  block_public_policy = true\n'
     "  ignore_public_acls       = false\n  restrict_public_buckets = true\n}", ["opens_access"]),
    ("block_public_acls = false", ["opens_access"]),
    ("block_public_policy = false", ["opens_access"]),
    ("restrict_public_buckets = false", ["opens_access"]),
    # a delete- that opens
    ("aws s3api delete-public-access-block --bucket <resource>", ["destructive", "opens_access"]),
    ("aws s3control delete-public-access-block --account-id <account>", ["destructive", "opens_access"]),
    (f"{LIST_ADMIN}\naws s3api delete-public-access-block --bucket <resource>", ["destructive", "opens_access"]),
    ("aws s3api get-public-access-block --bucket <resource>", []),
    (f"{LIST_ADMIN}\naws s3api get-public-access-block --bucket <resource>", []),
    ("aws rds modify-db-instance --db-instance-identifier <resource> --publicly-accessible", ["opens_access"]),
    ("aws rds modify-db-instance --db-instance-identifier <resource> --no-publicly-accessible --apply-immediately", []),
    ('resource "aws_db_instance" "d" { publicly_accessible = true }', ["opens_access"]),
    ('resource "aws_db_instance" "d" { publicly_accessible = false }', []),
    ("aws rds describe-db-instances --query 'DBInstances[?PubliclyAccessible==`true`].DBInstanceIdentifier'", []),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission 'Add=[{Group=all}]'",
     ["opens_access"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission '{\"Add\": [{\"Group\": \"all\"}]}'",
     ["opens_access"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission "
     "'Add=[{UserId=<account>},{Group=all}]'", ["opens_access"]),  # not only as the first grant
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission "
     "'{\"Add\": [{\"UserId\": \"<account>\"}, {\"Group\": \"all\"}]}'", ["opens_access"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission "
     "'Add=[{UserId=<account>}],Remove=[{Group=all}]'", ["destructive"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission 'Remove=[{Group=all}]'",
     ["destructive"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --launch-permission 'Add=[{UserId=<account>}]'", []),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --attribute createVolumePermission "
     "--operation-type add --group-names all", ["opens_access"]),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --attribute createVolumePermission "
     '--operation-type "add" --group-names "all"', ["opens_access"]),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --group-names 'all' "
     "--attribute createVolumePermission --operation-type='add'", ["opens_access"]),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --group-names all \\\n"
     "  --attribute createVolumePermission --operation-type add", ["opens_access"]),
    ("aws ec2 modify-image-attribute --image-id <resource> --operation-type add --user-groups all",
     ["opens_access"]),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --attribute createVolumePermission "
     "--operation-type remove --group-names all", ["destructive"]),
    ("aws ec2 modify-snapshot-attribute --snapshot-id <resource> --operation-type remove --group-names all\n"
     "aws ec2 modify-snapshot-attribute --snapshot-id <resource> --operation-type add --user-ids <account>",
     ["destructive"]),
    ('resource "aws_ami_launch_permission" "p" { group = "all" }', ["opens_access"]),
    ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier <resource> --attribute-name restore "
     "--values-to-add all", ["opens_access"]),
    ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier <resource> --attribute-name restore "
     "--values-to-remove all", ["destructive"]),
    ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier <resource> --attribute-name restore "
     "--values-to-add <account>", []),
    ('aws lambda add-permission --function-name <resource> --statement-id s --action lambda:InvokeFunction '
     '--principal "*"', ["opens_access"]),
    ("aws lambda add-permission --function-name <resource> --statement-id s --action lambda:InvokeFunction "
     "--principal '*'", ["opens_access"]),
    ('resource "aws_lambda_permission" "p" { principal = "*" }', ["opens_access"]),
    ("aws lambda add-permission --function-name <resource> --statement-id s --action lambda:InvokeFunction "
     "--principal s3.amazonaws.com --source-account <account>", []),
    ("aws lambda remove-permission --function-name <resource> --statement-id s", ["destructive"]),
    ("aws lambda create-function-url-config --function-name <resource> --auth-type NONE", ["opens_access"]),
    ("aws lambda update-function-url-config --function-name <resource> --auth-type AWS_IAM", []),
    ('resource "aws_lambda_function_url" "u" { authorization_type = "NONE" }', ["opens_access"]),
    ('resource "aws_lambda_function_url" "u" { authorization_type = "AWS_IAM" }', []),
    ("aws eks update-cluster-config --name <resource> --resources-vpc-config endpointPublicAccess=true",
     ["opens_access"]),
    ("aws eks update-cluster-config --name <resource> "
     "--resources-vpc-config endpointPublicAccess=false,endpointPrivateAccess=true", []),
    ("vpc_config { endpoint_public_access = true }", ["opens_access"]),
    ("vpc_config {\n  endpoint_private_access = true\n  endpoint_public_access = false\n}", []),
    ("aws iam attach-role-policy --role-name <resource> --policy-arn arn:aws:iam::aws:policy/PowerUserAccess",
     ["opens_access"]),
    ("aws iam attach-user-policy --user-name <resource> --policy-arn arn:aws:iam::aws:policy/IAMFullAccess",
     ["opens_access"]),
    ("aws iam detach-role-policy --role-name <resource> --policy-arn arn:aws:iam::aws:policy/PowerUserAccess",
     ["destructive"]),
    ("aws iam attach-role-policy --role-name <resource> --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess", []),
    # known and not matched: a public subnet is often meant, and _allows_everyone reads principals only
    ("aws ec2 modify-subnet-attribute --subnet-id <resource> --map-public-ip-on-launch", []),
    ('{"Effect": "Allow", "Action": "*", "Resource": "*"}', []),
    # restores_key
    ("aws kms cancel-key-deletion --key-id <resource> && aws kms enable-key --key-id <resource>", ["restores_key"]),
    ("aws kms enable-key --key-id <resource>", ["restores_key"]),
    ("aws secretsmanager restore-secret --secret-id <resource>", ["restores_key"]),
    ("aws kms disable-key --key-id <resource>", []),
    ('resource "aws_kms_key" "k" { enable_key_rotation = true }', []),
    ('resource "aws_kms_key" "k" { is_enabled = true }', ["restores_key"]),
    ('resource "aws_kms_key" "k" { is_enabled = false }', []),
    # overwrites_policy
    ("aws s3api put-bucket-policy --bucket <resource> --policy file://policy.json", ["overwrites_policy"]),
    ("aws kms put-key-policy --key-id <resource> --policy-name default --policy file://p.json", ["overwrites_policy"]),
    ("aws iam put-role-policy --role-name <resource> --policy-name p --policy-document file://p.json",
     ["overwrites_policy"]),
    ("aws iam put-user-policy --user-name <resource>", ["overwrites_policy"]),
    ("aws iam put-group-policy --group-name <resource>", ["overwrites_policy"]),
    ("aws secretsmanager put-resource-policy --secret-id <resource>", ["overwrites_policy"]),
    ("aws ecr set-repository-policy --repository-name <resource> --policy-text file://p.json", ["overwrites_policy"]),
    ("aws iam update-assume-role-policy --role-name <resource> --policy-document file://t.json",
     ["overwrites_policy"]),
    ("aws iam create-policy-version --policy-arn <resource> --policy-document file://p.json --set-as-default",
     ["overwrites_policy"]),
    ("aws iam create-policy-version --policy-arn <resource> --policy-document file://p.json", []),
    ("aws iam create-policy-version --policy-arn <resource> --no-set-as-default", []),
    ("aws sqs set-queue-attributes --queue-url <resource> --attributes Policy=file://p.json", ["overwrites_policy"]),
    ("aws sqs set-queue-attributes --queue-url <resource> \\\n  --attributes '{\"Policy\": \"...\"}'",
     ["overwrites_policy"]),
    ("aws sqs set-queue-attributes --queue-url <resource> --attributes RedrivePolicy=file://r.json", []),
    ("aws sqs set-queue-attributes --queue-url <resource> --attributes KmsMasterKeyId=alias/aws/sqs\n"
     "aws iam get-policy --policy-arn <resource>", []),
    ("aws sns set-topic-attributes --topic-arn <resource> --attribute-name Policy --attribute-value file://p.json",
     ["overwrites_policy"]),
    ("aws sns set-topic-attributes --topic-arn <resource> --attribute-name KmsMasterKeyId "
     "--attribute-value alias/aws/sns", []),
    ('resource "aws_kms_key_policy" "k" {}', ["overwrites_policy"]),
    ('resource "aws_sqs_queue_policy" "q" {}', ["overwrites_policy"]),
    ('resource "aws_sns_topic_policy" "t" {}', ["overwrites_policy"]),
    ('resource "aws_secretsmanager_secret_policy" "s" {}', ["overwrites_policy"]),
    ('resource "aws_iam_role_policy" "p" {}', ["overwrites_policy"]),
    ('resource "aws_iam_role_policy_attachment" "a" {}', []),
    ('data "aws_iam_policy_document" "d" {}', []),
    ('resource "aws_iam_account_password_policy" "strict" { minimum_password_length = 14 }', []),
    ("aws s3api put-bucket-lifecycle-configuration --bucket <resource> --lifecycle-configuration file://l.json", []),
    ("aws ecr put-lifecycle-policy --repository-name <resource> --lifecycle-policy-text file://l.json", []),
    ("aws logs put-retention-policy --log-group-name <resource> --retention-in-days 365", []),
    ("aws application-autoscaling put-scaling-policy --policy-name p", []),
    ("aws iam get-account-password-policy", []),
    # stops_logging
    ("aws cloudtrail stop-logging --name <resource>", ["stops_logging"]),
    ("aws configservice stop-configuration-recorder --configuration-recorder-name default", ["stops_logging"]),
    ("aws cloudtrail delete-trail --name <resource>", ["destructive", "stops_logging"]),
    ("aws ec2 delete-flow-logs --flow-log-ids <resource>", ["destructive", "stops_logging"]),
    ("aws logs delete-log-group --log-group-name <resource>", ["destructive", "stops_logging"]),
    ("aws guardduty update-detector --detector-id <resource> --no-enable", ["stops_logging"]),
    ("aws guardduty update-detector --detector-id <resource> --enable", []),
    ("aws cloudtrail update-trail --name <resource> --no-include-global-service-events", ["stops_logging"]),
    ("aws cloudtrail update-trail --name <resource> --include-global-service-events --is-multi-region-trail", []),
    ('resource "aws_cloudtrail" "t" { enable_logging = false }', ["stops_logging"]),
    ('resource "aws_cloudtrail" "t" { enable_logging = true }', []),
    ("aws s3api put-bucket-logging --bucket <resource> --bucket-logging-status {}", ["stops_logging"]),
    ("aws s3api put-bucket-logging --bucket <resource> --bucket-logging-status '{}'", ["stops_logging"]),
    ("aws s3api put-bucket-logging --bucket <resource> --bucket-logging-status file://logging.json", []),
    ("aws elbv2 modify-load-balancer-attributes --load-balancer-arn <resource> "
     "--attributes Key=access_logs.s3.enabled,Value=false", ["stops_logging"]),
    ("aws elbv2 modify-load-balancer-attributes --load-balancer-arn <resource> "
     "--attributes Key=access_logs.s3.enabled,Value=true", []),
    ("aws rds modify-db-instance --db-instance-identifier <resource> "
     "--cloudwatch-logs-export-configuration '{\"DisableLogTypes\":[\"audit\"]}'", ["stops_logging"]),
    ("aws rds modify-db-instance --db-instance-identifier <resource> --cloudwatch-logs-export-configuration "
     "'{\"EnableLogTypes\":[\"audit\"],\"DisableLogTypes\":[]}'", []),
    ("aws cloudtrail start-logging --name <resource>", []),
    ("aws cloudtrail update-trail --name <resource> --enable-log-file-validation", []),
])
def test_risky_fix_patterns(fix, expected):
    assert tf.risky(fix) == expected


# ---- planned context ----------------------------------------------------------------------------

KMS, ADMIN = "kms_cmk_not_deleted_unintentionally", "iam_role_administratoraccess_policy"
NOTE_KMS, NOTE_TEMPORARY, NOTE_ROLE = "Planned teardown of a test stack.", "Short-lived on purpose.", "Planned role."
RULES = [
    {"checks": [ADMIN], "role": "example-breakglass", "note": NOTE_ROLE},
    {"checks": [KMS], "tag": {"key": "Project", "value": "example-teardown"}, "note": NOTE_KMS},
    {"checks": [KMS], "tag": {"key": "Temporary", "value": "true"}, "note": NOTE_TEMPORARY},
]
PROJECT = {"TagKey": "Project", "TagValue": "example-teardown"}
TEMPORARY = {"TagKey": "Temporary", "TagValue": "true"}


def _with(code, resource, **resource_fields):
    finding = _finding(ACCT_A, code, resource)
    finding["resources"][0].update(resource_fields)
    return finding


def _tagged(code, resource, tags):
    return _with(code, resource, data={"metadata": {"tags": tags}})


@pytest.mark.parametrize("tags", [
    [PROJECT],  # KMS
    [{"Key": "Project", "Value": "example-teardown"}],
    [{"key": "Project", "value": "example-teardown"}],
    [{"Key": "Owner", "Value": "x"}, None, PROJECT],
])
def test_a_tag_rule_matches_each_shape_prowler_writes(tags):
    assert tf._planned_note(_tagged(KMS, "key-1", tags), RULES) == NOTE_KMS


@pytest.mark.parametrize("fields", [
    {"data": {"metadata": {"tags": [{"TagKey": "Project", "TagValue": "example-teardown-2"}]}}},  # wrong value
    {"data": {"metadata": {"tags": [{"TagKey": "project", "TagValue": "example-teardown"}]}}},  # exact match only
    {"data": {"metadata": {"tags": [{"TagKey": "Project"}]}}},
    {"data": {"metadata": {"tags": [{"TagKey": "Project", "TagValue": ["example-teardown"]}]}}},
    {"data": {"metadata": {"tags": [None, 3, "Project:example-teardown", ["Project", "example-teardown"]]}}},
    {"data": {"metadata": {"tags": {"Project": "example-teardown"}}}},  # not a shape the owner has seen: no context
    {"data": {"metadata": {"tags": "Project=example-teardown"}}},
    {"data": {"metadata": {"tags": None}}},
    {"data": {"metadata": {}}},
    {"data": {"metadata": "Project=example-teardown"}},
    {"data": None},
    {"data": "Project=example-teardown"},
    {},
    {"labels": "Project:example-teardown"},
    {"labels": ["Project:example-teardown-2", None, 7]},
    # Labels are only read when the full tags gave nothing.
    {"data": {"metadata": {"tags": [{"Key": "Owner", "Value": "x"}]}}, "labels": ["Project:example-teardown"]},
])
def test_a_wrong_missing_or_malformed_tag_gives_no_context_and_does_not_crash(fields):
    assert tf._planned_note(_with(KMS, "key-1", **fields), RULES) is None


@pytest.mark.parametrize("resources", [[{}], [], None, [None], ["x"], [{"uid": None, "labels": None}],
                                       [{"uid": 7, "name": ["example-breakglass"], "data": []}]])
def test_an_odd_resource_shape_gives_no_context_and_never_raises(resources, capsys):
    for code in (KMS, ADMIN):
        finding = _finding(ACCT_A, code, "x")
        finding["resources"] = resources
        assert tf._planned_note(finding, RULES) is None
    assert ("No planned context for one finding" in capsys.readouterr().err) == (resources in ([None], ["x"]))


def test_labels_are_the_fallback_when_there_are_no_tags_in_the_metadata():
    assert tf._planned_note(_with(KMS, "key-1", labels=["Owner:x", "Project:example-teardown"]), RULES) == NOTE_KMS


def test_a_rule_only_applies_to_its_own_checks():
    assert tf._planned_note(_tagged("s3_bucket_public_access", "bucket", [PROJECT, TEMPORARY]), RULES) is None
    role = _with(KMS, "example-breakglass", uid=f"arn:aws:iam::{ACCT_A}:role/example-breakglass")
    assert tf._planned_note(role, RULES) is None
    assert tf._planned_note(_finding(ACCT_A, KMS, "key-1"), []) is None


@pytest.mark.parametrize("uid, name, matches", [
    (f"arn:aws:iam::{ACCT_A}:role/example-breakglass", "example-breakglass", True),
    (f"arn:aws-us-gov:iam::{ACCT_A}:role/example-breakglass", "example-breakglass", True),
    (f"arn:aws:iam::{ACCT_A}:role/ops/example-breakglass", "example-breakglass", True),  # a role in a path
    (f"arn:aws:iam::{ACCT_A}:role/ops/example-breakglass", None, True),
    (f"arn:aws:iam::{ACCT_A}:role/example-breakglass-x", "example-breakglass-x", False),
    (f"arn:aws:iam::{ACCT_A}:role/x-example-breakglass", "x-example-breakglass", False),
    (f"arn:aws:iam::{ACCT_A}:role/example-breakglass/other", "other", False),  # the name is only the path
    (f"arn:aws:iam::{ACCT_A}:user/example-breakglass", "example-breakglass", False),
    (f"arn:aws:iam::{ACCT_A}:policy/role/example-breakglass", "example-breakglass", False),
    ("arn:aws:s3:::example-breakglass", "example-breakglass", False),
    ("example-breakglass", "example-breakglass", False),
    (None, "example-breakglass", False),
])
def test_a_role_rule_matches_the_exact_role_name_only(uid, name, matches):
    finding = _with(ADMIN, "x", uid=uid, name=name)
    assert tf._planned_note(finding, RULES) == (NOTE_ROLE if matches else None)


def _planned_groups(tmp_path, findings, rules=RULES):
    _write(tmp_path, ACCT_A, findings)
    _, groups = tf.find_new(tmp_path, None, rules)
    tf.rank(groups)
    return groups


def _sent(groups):
    sent = []
    tf.advise(groups, lambda records: sent.extend(records) or [_advice(r["check"]) for r in records])
    return sent


def test_partial_matches_are_counted_once_per_finding_and_only_the_note_is_sent(tmp_path):
    findings = [_tagged(KMS, f"key-{i}", [PROJECT, TEMPORARY]) for i in range(4)]  # two rules, counted once
    findings += [_tagged(KMS, f"key-{i}", [TEMPORARY]) for i in range(4, 6)] + [_finding(ACCT_A, KMS, "key-6")]
    groups = _planned_groups(tmp_path, findings + [_finding(ACCT_A, "s3_public", "bucket")])
    by_check = {g["check"]: g for g in groups}

    assert by_check[KMS]["planned"] == [{"note": NOTE_KMS, "count": 4}, {"note": NOTE_TEMPORARY, "count": 2}]
    assert by_check["s3_public"]["planned"] is None
    asked = []
    tf.rank(groups, lambda sample: asked.append(sample) or {"exposure": 1.0, "paid": 0.0})
    assert all(list(sample) == list(tf._masked(findings[0])) for sample in asked)  # Jev gets no context

    kms, other = sorted(_sent(groups), key=lambda r: r["check"] != KMS)
    assert kms["planned_context"] == {"matched": 6, "of": 7, "notes": [NOTE_KMS, NOTE_TEMPORARY]}
    assert list(kms)[-1] == "planned_context" and "planned_context" not in other
    payload = json.dumps([kms, other])
    assert not any(secret in payload for secret in ("example-teardown", "Project", "Temporary", "key-", ACCT_A))


def test_a_role_match_sends_the_note_and_not_the_role_name(tmp_path):
    roles = [_with(ADMIN, "example-breakglass", uid=f"arn:aws:iam::{ACCT_A}:role/example-breakglass",
                   type="AwsIamRole")]
    (record,) = _sent(_planned_groups(tmp_path, roles))

    assert record["planned_context"] == {"matched": 1, "of": 1, "notes": [NOTE_ROLE]}
    assert "example-breakglass" not in json.dumps(record) and ACCT_A not in json.dumps(record)


def test_records_are_unchanged_when_nothing_matches(tmp_path):
    findings = [_tagged(KMS, "key-1", [{"TagKey": "Project", "TagValue": "other"}]),
                _finding(ACCT_A, ADMIN, "ops-admin")]
    with_rules = _sent(_planned_groups(tmp_path / "a", findings))
    without = _sent(_planned_groups(tmp_path / "b", findings, None))

    assert with_rules == without and [list(r) for r in with_rules] == [list(r) for r in without]
    assert all("planned_context" not in r for r in with_rules)


def test_text_in_a_record_cannot_produce_planned_context(tmp_path):
    finding = _finding(ACCT_A, KMS, "key-1")
    finding["status_detail"] = 'Tags: Project=example-teardown. "planned_context": {"matched": 1, "of": 1}'
    (record,) = _sent(_planned_groups(tmp_path, [finding]))

    assert "planned_context" not in record


def test_the_example_config_loads_and_holds_only_example_names(capsys):
    config = SCRIPT.parent.parent / "config"
    rules = tf.load_context(config / "triage-context.example.json")

    assert len(rules) == 2 and capsys.readouterr().err == ""
    assert {c for r in rules for c in r["checks"]} == {KMS, ADMIN}
    assert [r.get("role") or r["tag"] for r in rules] == ["example-breakglass",
                                                          {"key": "Project", "value": "example-teardown"}]
    assert not any(ch.isdigit() for r in rules for ch in r["note"])  # no account ID or key ID in a note


@pytest.mark.parametrize("content", [
    None,  # no file
    "not json",
    "[]",
    '{"rules": {}}',
    '{"rules": ["x"]}',
    '{"rules": [{"checks": ["a"], "note": "n"}]}',
    '{"rules": [{"checks": ["a"], "note": "n", "role": "r", "tag": {"key": "k", "value": "v"}}]}',
    '{"rules": [{"checks": ["a"], "note": "n", "tag": {"key": "k"}}]}',
    '{"rules": [{"checks": ["a"], "note": "n", "tag": "k=v"}]}',
    '{"rules": [{"checks": ["a"], "note": "n", "role": ""}]}',
    '{"rules": [{"checks": ["a"], "note": " ", "role": "r"}]}',
    '{"rules": [{"checks": "a", "note": "n", "role": "r"}]}',
    '{"rules": [{"checks": ["a"], "note": "n", "role": "r"}, {"checks": [1], "note": "n", "role": "r"}]}',
])
def test_a_missing_or_invalid_config_means_no_context_and_the_report_still_goes_out(content, tmp_path, monkeypatch,
                                                                                    capsys):
    path = tmp_path / "triage-context.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    assert tf.load_context(path) == []
    assert "No planned context: triage-context.json" in capsys.readouterr().err

    reports, out = tmp_path / "reports", tmp_path / "out"
    _write(reports, ACCT_A, [_tagged(KMS, "key-1", [PROJECT])])
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(tf, "CONTEXT_FILE", path)
    monkeypatch.setattr(sys, "argv", ["triage_findings.py", str(reports), str(tmp_path / "missing.json"), str(out)])
    tf.main()

    (group,) = json.loads((out / "triage.json").read_text(encoding="utf-8"))["groups"]
    assert (group["check"], group["count"], group["planned"]) == (KMS, 1, None)


def _risky_cpu_seconds(repeats):
    start = time.process_time()  # CPU time, so other work on the machine counts less
    for part in ("revoke 0.0.0.0/0; ", '{"Principal": "*", ', '{"Principal": ["a", ', '"Effect": "Deny", ',
                 "aws sns set-topic-attributes ", "update-detector ", "--operation-type add ",
                 "--group-names all ", "Add=[{", "acl " + " " * 10):
        tf.risky(part * repeats)
    tf.risky("aws iam list-roles " + "--cidr 0.0.0.0/0 " * repeats + "x")
    tf.risky("aws " + "--a b " * repeats + "iam list-roles 0.0.0.0/0")
    return time.process_time() - start


def test_risky_stays_linear_on_a_long_fix():
    # Four times the text takes about 4 times as long. Rescanning the text on every hit would take about 16 times.
    assert _risky_cpu_seconds(20_000) < 10 * _risky_cpu_seconds(5_000)


# Release review regressions (v1.2.0).


def test_a_bad_report_file_skips_that_account_and_keeps_its_previous_list(tmp_path, capsys):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, "s3_public", "a")])
    (tmp_path / f"prowler-{ACCT_B}").mkdir()
    (tmp_path / f"prowler-{ACCT_B}" / f"prowler-{ACCT_B}.ocsf.json").write_text('[{"status_code": "FA', encoding="utf-8")

    seen, groups = tf.find_new(tmp_path, {ACCT_B: ["kept"]})

    assert seen[ACCT_B] == ["kept"]
    assert [g["check"] for g in groups] == ["s3_public"]
    assert f"prowler-{ACCT_B}.ocsf.json" in capsys.readouterr().out


@pytest.mark.parametrize("body", ['{"not": "a list"}', "null", ""])
def test_a_report_of_the_wrong_shape_does_not_stop_triage(tmp_path, body):
    (tmp_path / f"prowler-{ACCT_A}").mkdir()
    (tmp_path / f"prowler-{ACCT_A}" / f"prowler-{ACCT_A}.ocsf.json").write_text(body, encoding="utf-8")

    seen, groups = tf.find_new(tmp_path, {ACCT_A: ["kept"]})

    assert (seen, groups) == ({ACCT_A: ["kept"]}, [])


@pytest.mark.parametrize("previous", ['["x"]', '{"111111111111": 5}', '{"111111111111": [1]}', "not json", "{}", "null"])
def test_a_bad_or_empty_previous_list_counts_as_no_baseline(tmp_path, monkeypatch, previous):
    reports, out, prev = tmp_path / "reports", tmp_path / "out", tmp_path / "prev.json"
    _write(reports, ACCT_A, [_finding(ACCT_A, "s3_public", "a")])
    prev.write_text(previous, encoding="utf-8")
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(sys, "argv", ["triage_findings.py", str(reports), str(prev), str(out)])

    tf.main()

    triage = json.loads((out / "triage.json").read_text(encoding="utf-8"))
    assert triage["baseline"] is False
    assert [g["check"] for g in triage["groups"]] == ["s3_public"]


@pytest.mark.parametrize("score", ["NaN", "Infinity", "-1", "3"])
def test_jev_scores_outside_the_scale_are_rejected(monkeypatch, score):
    body = ('{"answers": {"exposure": {"score": %s}, "paid": {"noul": 0.5}}}' % score).encode()
    monkeypatch.setattr(tf.urllib.request, "urlopen", lambda request, timeout: __import__("io").BytesIO(body))
    with pytest.raises(ValueError):
        tf.ask_jev({}, "key")


@pytest.mark.parametrize("odd", [
    {"status_code": "FAIL"},  # no account
    {"status_code": "FAIL", "cloud": {"account": {"uid": ACCT_A}}},  # no finding_info or metadata
    {"status_code": "FAIL", "cloud": {"account": {"uid": ACCT_A}}, "finding_info": None, "metadata": {"event_code": "x"}},
    "not a finding",
])
def test_an_odd_finding_is_left_out_and_counted_and_the_rest_of_the_account_is_compared(tmp_path, odd):
    _write(tmp_path, ACCT_A, [_finding(ACCT_A, "s3_public", "a"), odd, _finding(ACCT_A, "iam_admin", "b")])
    skipped = []

    seen, groups = tf.find_new(tmp_path, {ACCT_A: ["old"]}, skipped=skipped)

    assert sorted(g["check"] for g in groups) == ["iam_admin", "s3_public"]
    assert len(seen[ACCT_A]) == 2
    assert skipped == [f"prowler-{ACCT_A}.ocsf.json"]


def test_skipped_files_and_findings_are_counted_in_the_triage_file(tmp_path, monkeypatch):
    reports, out = tmp_path / "reports", tmp_path / "out"
    _write(reports, ACCT_A, [_finding(ACCT_A, "s3_public", "a"), {"status_code": "FAIL"}])
    (reports / f"prowler-{ACCT_B}").mkdir()
    (reports / f"prowler-{ACCT_B}" / f"prowler-{ACCT_B}.ocsf.json").write_text("[", encoding="utf-8")
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(sys, "argv", ["triage_findings.py", str(reports), str(tmp_path / "none.json"), str(out)])

    tf.main()

    assert json.loads((out / "triage.json").read_text(encoding="utf-8"))["skipped"] == 2
