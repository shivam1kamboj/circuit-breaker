"""T-005: the exclusion list and ask-first mode.

Pure rules (src/cbpoc/exclusions.py, src/cbpoc/askfirst.py), and the same rules in the detector
Lambda (aws/step4_service.py) under moto: what is written where, and when, on a fake clock.
Not checked here (needs AWS): real alert delivery, Lambda runs that last N s, and the block's effect.
"""

from __future__ import annotations

import itertools
import json
import math

import pytest

from cbpoc import askfirst, exclusions
from cbpoc.exclusions import Rule

# ---------------------------------------------------------------- exclusion list: pure rule ---


def test_parse_accepts_the_three_kinds_and_ignores_blanks():
    assert exclusions.parse(" role:cbpoc-svc-breakglass-* , ,session:oncall-?,principal:alice@ex.com") == [
        Rule("role", "cbpoc-svc-breakglass-*"), Rule("session", "oncall-?"), Rule("principal", "alice@ex.com")]
    assert exclusions.parse("") == [] and exclusions.parse(None) == []


@pytest.mark.parametrize("bad", ["user:alice", "alice", "role:", "session: ", "role:*", "principal:?*", "role:**"])
def test_parse_refuses_typos_and_match_everything(bad):
    with pytest.raises(ValueError):
        exclusions.parse(bad)


def test_excluded_matches_each_kind_and_nothing_else():
    rules = exclusions.parse("role:cbpoc-svc-breakglass-*,session:oncall-*,principal:alice@ex.com,"
                             "principal:AROAJEWEL:deploy-bot")
    ex = exclusions.excluded
    assert str(ex(rules, "cbpoc-svc-breakglass-admin", "AROAX:anyone")) == "role:cbpoc-svc-breakglass-*"
    assert str(ex(rules, "cbpoc-svc-entry-1", "AROAX:oncall-bob")) == "session:oncall-*"
    assert str(ex(rules, "cbpoc-svc-entry-1", "AROAX:s1", source_identity="alice@ex.com")) == "principal:alice@ex.com"
    assert str(ex(rules, "cbpoc-svc-billing-admin", "AROAJEWEL:deploy-bot")) == "principal:AROAJEWEL:deploy-bot"
    # near misses: case, a sibling session of a protected one, another role id with the same name
    assert ex(rules, "cbpoc-svc-entry-1", "AROAX:Oncall-bob") is None
    assert ex(rules, "cbpoc-svc-entry-1", "AROAX:stolen", source_identity="mallory@ex.com") is None
    assert ex(rules, "cbpoc-svc-entry-1", "AROAOTHER:deploy-bot") is None
    assert exclusions.role_excluded(rules, "cbpoc-svc-breakglass-admin") is not None
    assert exclusions.role_excluded(rules, "cbpoc-svc-entry-1") is None


# ------------------------------------------------------------------- ask-first: pure rule ---


def test_silence_blocks_at_n_and_yes_only_makes_it_earlier():
    assert askfirst.decide(100.0, 30, poll=1) == askfirst.Outcome(True, 130.0, "silence")
    assert askfirst.decide(100.0, 30, poll=1, t_yes=107.2) == askfirst.Outcome(True, 108.0, "yes")
    for t_yes in (100.0, 113.5, 129.99, 130.0, 500.0):
        out = askfirst.decide(100.0, 30, poll=1, t_yes=t_yes)
        assert out.blocked and out.t <= 130.0


def test_no_before_the_final_read_releases_and_no_after_it_does_not():
    assert askfirst.decide(0.0, 30, poll=2, t_no=11.0) == askfirst.Outcome(False, 12.0, "no")
    assert askfirst.decide(0.0, 30, poll=2, t_no=29.5) == askfirst.Outcome(False, 30.0, "no")  # final read
    assert askfirst.decide(0.0, 30, poll=2, t_no=30.0) == askfirst.Outcome(False, 30.0, "no")
    assert askfirst.decide(0.0, 30, poll=2, t_no=30.1).blocked
    # a "yes" already read wins over a later "no"; both in one poll interval: "no" wins
    assert askfirst.decide(0.0, 30, poll=2, t_yes=3.0, t_no=5.0) == askfirst.Outcome(True, 4.0, "yes")
    assert askfirst.decide(0.0, 30, poll=2, t_yes=4.5, t_no=5.0) == askfirst.Outcome(False, 6.0, "no")


@pytest.mark.parametrize("n", [0, -1, 840.01, 3600, math.nan])
def test_n_must_fit_one_lambda_run(n):
    with pytest.raises(ValueError):
        askfirst.check_n(n)


def test_lambda_timeout_and_limits():
    assert askfirst.ASK_MAX_S == 840.0
    assert askfirst.lambda_timeout(30) == 90 and askfirst.lambda_timeout(840) == 900


def test_damage_bound_adds_n_to_the_delay():
    assert askfirst.damage_bound(1.0, 14.7) == pytest.approx(14.7)          # contain mode: v x D
    assert askfirst.damage_bound(1.0, 14.7, 60) == pytest.approx(74.7)      # ask first: v x (D + N)
    assert askfirst.damage_bound(10.0, 14.7, 60) - askfirst.damage_bound(10.0, 14.7) == pytest.approx(600)
    assert askfirst.max_contained_speed(50, 20, 15) == pytest.approx(2.0)
    assert askfirst.max_contained_speed(50, 20, 15, 60) == pytest.approx(0.4)
    assert askfirst.max_contained_speed(10, 20, 15) == 0.0


def test_false_lockouts_never_worse_than_contain_mode():
    s, h = 158_400, 12.0
    assert askfirst.false_lockouts(s, h) == pytest.approx(s * math.exp(-h))
    for q in (0.0, 0.1, 0.5, 1.0):
        assert askfirst.false_lockouts(s, h, q) <= askfirst.false_lockouts(s, h) + 1e-12
    with pytest.raises(ValueError):
        askfirst.false_lockouts(s, h, 1.5)


# ------------------------------------------------------------- the detector Lambda (moto) ---

moto = pytest.importorskip("moto", reason="moto not installed (uv pip install -r requirements-dev.txt)")
import boto3  # noqa: E402

from test_step4_autocontain import ACCT, detector, event, inline, run, statements, svc  # noqa: E402,F401
from test_step4_hops import DET, ENTRY, JEWEL, DECOY, arn, hop, roles_and_table, trust_deny_ids  # noqa: E402

STOLEN = "AROAENTRY:stolen"


def det(svc, monkeypatch, never_block=None, mode="contain", ask=None):
    if never_block is not None:
        monkeypatch.setenv("NEVER_BLOCK", never_block)
    if ask is not None:
        monkeypatch.setenv("ASK_SECONDS", str(ask))
        monkeypatch.setenv("ASK_POLL", "1")
    return detector(svc, monkeypatch, mode=mode)


def test_detector_rule_agrees_with_the_pure_rule(svc, monkeypatch):
    spec = "role:cbpoc-svc-breakglass-*,session:oncall-*,principal:alice@ex.com,principal:AROAJEWEL:bot"
    ns = det(svc, monkeypatch, spec)
    rules = exclusions.parse(spec)
    roles = ["cbpoc-svc-breakglass-admin", "cbpoc-svc-entry-1", "cbpoc-svc-billing-admin"]
    pids = ["AROAX:oncall-bob", "AROAX:stolen", "AROAJEWEL:bot", "AROAOTHER:bot"]
    sids = [None, "alice@ex.com", "mallory@ex.com"]
    for role, pid, sid in itertools.product(roles, pids, sids):
        pure = exclusions.excluded(rules, role, pid, source_identity=sid)
        assert ns["excluded"](role, pid, None, sid) == (str(pure) if pure else None), (role, pid, sid)


def test_excluded_session_and_principal_are_never_blocked(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, "session:oncall-*,principal:alice@ex.com")
    rec = run(ns, event(arn(ENTRY, "oncall-bob"), "AROAENTRY:oncall-bob"), capsys)
    assert rec["action"] == "skip: never-block list (session:oncall-*)"
    rec = run(ns, event(arn(ENTRY, "s1"), "AROAENTRY:s1", source_identity="alice@ex.com"), capsys)
    assert rec["action"] == "skip: never-block list (principal:alice@ex.com)"
    assert inline(ENTRY) == [] and trust_deny_ids(ENTRY) is None
    # anyone else is still blocked as before
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"].startswith("contained cbpoc-svc-deny-stolen")


def test_excluded_role_is_never_written_on(svc, monkeypatch, capsys):
    """The stolen session carries a source identity: the hop deny goes on every role in scope
    except the excluded one, and so does the trust-policy deny."""
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, "role:cbpoc-svc-breakglass-*")
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN, source_identity="mallory"), capsys)
    assert rec["action"].startswith("contained cbpoc-svc-deny-stolen (+1 roles for hops)")
    assert statements(JEWEL, "cbpoc-svc-deny-stolen")
    assert inline(DECOY) == [] and trust_deny_ids(DECOY) is None
    assert trust_deny_ids(JEWEL) == [STOLEN]
    assert inline(DET) == []
    # a session of the excluded role that touches a decoy: skipped
    rec = run(ns, event(arn(DECOY, "x"), "AROADECOY:x"), capsys)
    assert rec["action"] == "skip: never-block list (role:cbpoc-svc-breakglass-*)"


def test_hop_chase_stops_at_an_excluded_session(svc, monkeypatch, capsys):
    """stolen -> jewel (session 'oncall-x', excluded) -> decoy. The excluded session is neither
    blocked nor followed, so its own hop is not chased either: a stated hole."""
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, "session:oncall-*")
    run(ns, hop(ENTRY, STOLEN, JEWEL, "AROAJEWEL:oncall-x"), capsys)
    run(ns, hop(JEWEL, "AROAJEWEL:oncall-x", DECOY, "AROADECOY:y"), capsys)
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"].startswith("contained cbpoc-svc-deny-stolen (+0 hop sessions; trust deny 1 ids")
    assert inline(JEWEL) == [] and inline(DECOY) == []
    # a later hop by the excluded session is recorded, not chased
    assert run(ns, hop(JEWEL, "AROAJEWEL:oncall-x", DECOY, "AROADECOY:z"), capsys)["action"] == "hop recorded"


def test_malformed_never_block_fails_loudly(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, "user:alice")
    with pytest.raises(ValueError):
        ns["handler"](event(arn(ENTRY, "stolen"), STOLEN), None)
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["action"].startswith("error:")


# ask-first on a fake clock: SLEEP advances time; answers are written when their time passes


class Clock:
    def __init__(self, ns, pid, answers=()):
        self.t, self.pid, self.todo, self.sleeps = 1000.0, pid, sorted(answers), 0
        ns["NOW"], ns["SLEEP"] = self.now, self.sleep

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps += 1
        self.t += s
        while self.todo and self.todo[0][0] <= self.t:
            _, choice = self.todo.pop(0)
            boto3.client("dynamodb").update_item(
                TableName="cbpoc-svc-hops", Key={"pk": {"S": "A#" + self.pid}},
                UpdateExpression="SET answer = :a", ExpressionAttributeValues={":a": {"S": choice}})


def alert_queue():
    """An SNS topic with an SQS queue subscribed, to see what the alert sent."""
    sns, sqs = boto3.client("sns"), boto3.client("sqs")
    topic = sns.create_topic(Name="cbpoc-svc-alerts")["TopicArn"]
    q = sqs.create_queue(QueueName="alerts")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn)
    return topic, lambda: [json.loads(json.loads(m["Body"])["Message"])
                           for m in sqs.receive_message(QueueUrl=q, MaxNumberOfMessages=10).get("Messages", [])]


def test_ask_silence_alerts_then_blocks_after_n(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    topic, received = alert_queue()
    monkeypatch.setenv("ALERT_TOPIC", topic)
    ns = det(svc, monkeypatch, mode="ask", ask=30)
    clock = Clock(ns, STOLEN)
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"].startswith("blocked after 30.0 s (silence; alert log+sns): contained cbpoc-svc-deny-stolen")
    assert clock.t == 1030.0 and clock.sleeps == 30
    (msg,) = received()
    assert msg["principalId"] == STOLEN and "30 s" in msg["alert"] and msg["answer"].endswith("no|yes")
    assert statements(ENTRY, "cbpoc-svc-deny-stolen")[0]["Condition"]["StringEquals"] == {"aws:userid": STOLEN}


def test_ask_no_releases_and_is_remembered(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=30)
    Clock(ns, STOLEN, answers=[(1012.0, "no")])
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"] == "released: a person answered no after 12.0 s (alert log)"
    assert inline(ENTRY) == [] and trust_deny_ids(ENTRY) is None
    # the same session touches a decoy again: the person's answer stands
    assert run(ns, event(arn(ENTRY, "stolen"), STOLEN, rid="r2"), capsys)["action"] == \
        "skip: a person answered no for this session"


def test_ask_yes_blocks_at_once(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=300)
    clock = Clock(ns, STOLEN, answers=[(1004.5, "yes")])
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"].startswith("blocked after 5.0 s (yes; alert log)")
    assert clock.t == 1005.0 and inline(ENTRY) == ["cbpoc-svc-deny-stolen"]


@pytest.mark.parametrize("n,answers", [(30, []), (30, [(1007.3, "yes")]), (30, [(1029.5, "no")]),
                                       (30, [(1030.0, "no")]), (30, [(1003.0, "yes"), (1005.0, "no")]),
                                       (10, [(1100.0, "no")])])
def test_detector_matches_the_pure_rule(svc, monkeypatch, capsys, n, answers):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=n)
    clock = Clock(ns, STOLEN, answers=answers)
    action = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)["action"]
    t = {c: t for t, c in answers}
    want = askfirst.decide(1000.0, n, poll=1, t_yes=t.get("yes"), t_no=t.get("no"))
    assert action.startswith("blocked") == want.blocked, action
    assert clock.t == pytest.approx(want.t)


def test_ask_second_catch_while_pending_and_overdue(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=30)
    clock = Clock(ns, STOLEN)
    # a question is pending (as if another run is waiting on it)
    boto3.client("dynamodb").put_item(TableName="cbpoc-svc-hops", Item={
        "pk": {"S": "A#" + STOLEN}, "role": {"S": ENTRY}, "t_alert": {"N": "990"}, "due": {"N": "1020"}})
    assert run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)["action"] == "ask: already pending"
    assert inline(ENTRY) == []
    clock.t = 1081.0  # more than 60 s past due, never blocked: the waiting run died
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert rec["action"].startswith("ask: overdue, blocking now; contained cbpoc-svc-deny-stolen")
    assert run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)["action"] == "ask: already blocked"


def test_ask_mode_records_and_chases_hops(svc, monkeypatch, capsys):
    """While the question waits, hops are recorded; the block then contains them, and later hops
    by the blocked session are chased (as in contain mode)."""
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=5)
    Clock(ns, STOLEN)
    assert run(ns, hop(ENTRY, STOLEN, JEWEL, "AROAJEWEL:h1"), capsys)["action"] == "hop recorded"
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert "(+1 hop sessions" in rec["action"]
    assert run(ns, hop(ENTRY, STOLEN, DECOY, "AROADECOY:h2"), capsys)["action"].startswith("chased 1 session")


def test_ask_needs_a_valid_n_and_the_table(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = det(svc, monkeypatch, mode="ask", ask=900)
    with pytest.raises(ValueError):
        ns["handler"](event(arn(ENTRY, "stolen"), STOLEN), None)
    monkeypatch.delenv("HOPS_TABLE")
    ns = det(svc, monkeypatch, mode="ask", ask=30)
    assert run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)["action"].startswith("skip: ask mode needs HOPS_TABLE")


# ---------------------------------------------------------------- laptop side: arm, answer ---


def test_detector_env_validates_before_aws(svc):
    env = svc.detector_env("ask", 45, "role:cbpoc-svc-breakglass-*")
    assert env["MODE"] == "ask" and env["ASK_SECONDS"] == "45" and env["NEVER_BLOCK"] == "role:cbpoc-svc-breakglass-*"
    assert "ASK_SECONDS" not in svc.detector_env("contain") and "NEVER_BLOCK" not in svc.detector_env("contain")
    for bad in [("ask", None, None), ("ask", 900, None), ("contain", 30, None), ("contain", None, "role:*")]:
        with pytest.raises(ValueError):
            svc.detector_env(*bad)


def test_arm_ask_sets_timeout_and_answer_reaches_the_table(svc):
    svc.setup()
    lam = boto3.client("lambda", region_name="us-east-2")
    cfg = lambda: lam.get_function_configuration(FunctionName=svc.DET_FUNC)
    svc.arm(ask=120, never_block="session:oncall-*")
    assert cfg()["Timeout"] == 180
    assert cfg()["Environment"]["Variables"]["MODE"] == "ask"
    assert cfg()["Environment"]["Variables"]["NEVER_BLOCK"] == "session:oncall-*"
    svc.arm()
    assert cfg()["Timeout"] == 10 and "ASK_SECONDS" not in cfg()["Environment"]["Variables"]
    db = boto3.client("dynamodb", region_name="us-east-2")
    assert svc.answer(STOLEN, "no") is False  # nothing pending: nothing written
    assert "Item" not in db.get_item(TableName=svc.HOPS_TABLE, Key={"pk": {"S": "A#" + STOLEN}})
    db.put_item(TableName=svc.HOPS_TABLE, Item={"pk": {"S": "A#" + STOLEN}, "due": {"N": "1"}})
    assert svc.answer(STOLEN, "no") is True
    assert db.get_item(TableName=svc.HOPS_TABLE, Key={"pk": {"S": "A#" + STOLEN}})["Item"]["answer"]["S"] == "no"
    with pytest.raises(ValueError):
        svc.answer(STOLEN, "maybe")
    svc.disarm()
    svc.teardown()


def test_arm_and_answer_subcommands_dispatch(monkeypatch):
    from test_step4_autocontain import load
    mod, calls = load(), []
    monkeypatch.setattr(mod, "arm", lambda *a: calls.append(("arm", a)))
    monkeypatch.setattr(mod, "answer", lambda *a: calls.append(("answer", a)) or True)
    assert mod.main(["arm"]) == 0
    assert mod.main(["arm", "--ask", "60", "--never-block", "session:oncall-*"]) == 0
    assert mod.main(["answer", STOLEN, "no"]) == 0
    assert calls == [("arm", ()), ("arm", (60.0, "session:oncall-*")), ("answer", (STOLEN, "no"))]
