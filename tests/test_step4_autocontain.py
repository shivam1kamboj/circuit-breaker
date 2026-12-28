"""Offline checks of the breaker (automatic containment) in aws/step4_service.py, under moto.

What these check: the detector writes a deny for exactly the session that touched a decoy, only when
armed and only on this project's roles (never its own); if the session carries a source identity,
it also writes a deny for that identity on every other role, so sessions opened by role hops are
covered; its IAM permission has the same limits; the run summary
(times, sibling check, pass/fail) is computed correctly; the attack-auto / release paths run.
What they cannot check (moto does not deliver CloudTrail events or enforce IAM): real timing, and
that the deny really blocks the stolen session and not the sibling. Only an AWS run shows that.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("moto", reason="moto not installed (uv pip install -r requirements-dev.txt)")
import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "aws" / "step4_service.py"
ACCT = "123456789012"  # moto's default account


def load():
    spec = importlib.util.spec_from_file_location("step4_service", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def svc(tmp_path, monkeypatch):
    for k in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(k)
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-2",
                 "AWS_CONFIG_FILE": str(tmp_path / "none"),
                 "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"),
                 "AWS_EC2_METADATA_DISABLED": "true"}.items():
        monkeypatch.setenv(k, v)
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        mod = load()
        mod.DATA, mod.FIG = tmp_path / "data", tmp_path / "figures"  # never write into the repo
        mod.account.cache_clear()
        yield mod


def detector(svc, monkeypatch, mode="contain", scope="cbpoc-svc-"):
    """The detector Lambda's code, loaded as a module namespace (as Lambda would run it)."""
    monkeypatch.setenv("MODE", mode)
    monkeypatch.setenv("EXCLUDE", "cbpoc-svc-detector-role")
    monkeypatch.setenv("ROLE_PATH", "/cbpoc-svc/")
    if scope is None:
        monkeypatch.delenv("SCOPE", raising=False)
    else:
        monkeypatch.setenv("SCOPE", scope)
    ns = {}
    exec(compile(svc.DETECTOR_CODE, "index.py", "exec"), ns)
    return ns


def event(arn, principal_id, rid="rid-1", source_identity=None):
    u = {"arn": arn, "principalId": principal_id}
    if source_identity:  # where CloudTrail puts it: userIdentity.sessionContext.sourceIdentity
        u["sessionContext"] = {"sourceIdentity": source_identity, "attributes": {}}
    return {"source": "aws.secretsmanager", "time": "2026-12-15T00:00:00Z", "detail": {
        "requestID": rid, "eventName": "GetSecretValue",
        "userIdentity": u,
        "requestParameters": {"secretId": "cbpoc-svc/prod/deploy-user-access-key"}}}


def run(ns, ev, capsys):
    capsys.readouterr()
    ns["handler"](ev, None)
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def make_role(name, path="/cbpoc-svc/"):
    boto3.client("iam").create_role(RoleName=name, Path=path, AssumeRolePolicyDocument="{}")


def inline(name):
    return boto3.client("iam").list_role_policies(RoleName=name)["PolicyNames"]


def statements(role, name):
    doc = boto3.client("iam").get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    return doc["Statement"]


def test_detector_denies_exactly_the_session_that_touched_a_decoy(svc, monkeypatch, capsys):
    role = "cbpoc-svc-entry-20261215-120000"
    make_role(role)
    ns = detector(svc, monkeypatch)
    rec = run(ns, event(f"arn:aws:sts::{ACCT}:assumed-role/{role}/stolen-explorer-1",
                        "AROAEXAMPLE000057:stolen-explorer-1"), capsys)
    assert rec["action"] == ("contained cbpoc-svc-deny-stolen-explorer-1"
                             " (no source identity: role hops not covered)")
    assert rec["t_action"] >= rec["t_lambda"] and rec["rid"] == "rid-1"
    assert inline(role) == ["cbpoc-svc-deny-stolen-explorer-1"]
    (st,) = statements(role, inline(role)[0])
    assert (st["Effect"], st["Action"], st["Resource"]) == ("Deny", "*", "*")
    # exact match on the stolen session's user id: a sibling session of the same role
    # (same role id, other session name) does not match
    assert st["Condition"]["StringEquals"] == {"aws:userid": "AROAEXAMPLE000057:stolen-explorer-1"}
    assert "AROAEXAMPLE000057:sibling-1" != st["Condition"]["StringEquals"]["aws:userid"]


def test_detector_also_blocks_role_hops_through_the_source_identity(svc, monkeypatch, capsys):
    """The stolen session carries source identity 'alice-1'. Sessions it opens on other roles
    carry the same identity (AWS copies it and it cannot be changed), so a deny keyed on it,
    written on every role in scope, blocks them too, whenever they were opened."""
    role = "cbpoc-svc-entry-20261216-120000"
    for r in (role, "cbpoc-svc-billing-admin", "cbpoc-svc-breakglass-admin", "cbpoc-svc-app-role",
              "cbpoc-svc-detector-role"):
        make_role(r)
    make_role("cbpoc-svc-elsewhere", path="/other/")  # outside the project's path: never touched
    make_role("someone-elses-role")                    # outside the name scope: never touched
    rec = run(detector(svc, monkeypatch), event(f"arn:aws:sts::{ACCT}:assumed-role/{role}/stolen-1",
                                                "AROAENTRY:stolen-1", source_identity="alice-1"), capsys)
    name = "cbpoc-svc-deny-stolen-1"
    assert rec["action"] == f"contained {name} (+3 roles for hops)" and rec["sourceIdentity"] == "alice-1"
    session, hops = statements(role, name)  # own role: the session itself, and its hops
    assert session["Condition"]["StringEquals"] == {"aws:userid": "AROAENTRY:stolen-1"}
    assert hops["Condition"]["StringEquals"] == {"aws:SourceIdentity": "alice-1"}
    assert (hops["Effect"], hops["Action"], hops["Resource"]) == ("Deny", "*", "*")
    for r in ("cbpoc-svc-billing-admin", "cbpoc-svc-breakglass-admin", "cbpoc-svc-app-role"):
        assert statements(r, name) == [hops]  # other roles: only the hop deny
    for r in ("cbpoc-svc-detector-role", "cbpoc-svc-elsewhere", "someone-elses-role"):
        assert inline(r) == []


def test_a_hop_session_that_touches_a_decoy_is_contained_on_its_own_role(svc, monkeypatch, capsys):
    """Without a source identity, a hop session is still caught when it touches a decoy itself:
    the decoy role is in scope now, so its session gets its own deny."""
    for r in ("cbpoc-svc-breakglass-admin", "cbpoc-svc-entry-x"):
        make_role(r)
    rec = run(detector(svc, monkeypatch), event(
        f"arn:aws:sts::{ACCT}:assumed-role/cbpoc-svc-breakglass-admin/stolen-1-hop",
        "AROADECOY:stolen-1-hop"), capsys)
    assert rec["action"].startswith("contained cbpoc-svc-deny-stolen-1-hop")
    assert inline("cbpoc-svc-breakglass-admin") == ["cbpoc-svc-deny-stolen-1-hop"]
    assert inline("cbpoc-svc-entry-x") == []


@pytest.mark.parametrize("arn,pid,mode,scope,want", [
    # the breaker's own role: excluded, never touched
    (f"arn:aws:sts::{ACCT}:assumed-role/cbpoc-svc-detector-role/fn", "AROADET:fn",
     "contain", "cbpoc-svc-", "skip: role not in scope"),
    # a role outside the name scope
    (f"arn:aws:sts::{ACCT}:assumed-role/other-role/s", "AROAO:s",
     "contain", "cbpoc-svc-", "skip: role not in scope"),
    # the operator's own IAM user (e.g. warm-up probes): not a role session
    (f"arn:aws:iam::{ACCT}:user/operator", "AIDAOPERATOR", "contain", "cbpoc-svc-",
     "skip: not a role session"),
    # disarmed: only observes
    (f"arn:aws:sts::{ACCT}:assumed-role/cbpoc-svc-entry-x/stolen-1", "AROAX:stolen-1",
     "observe", "cbpoc-svc-", "observe"),
    # armed but no scope set: refuses to act on anything
    (f"arn:aws:sts::{ACCT}:assumed-role/cbpoc-svc-entry-x/stolen-1", "AROAX:stolen-1",
     "contain", None, "skip: no scope set"),
])
def test_detector_leaves_everything_else_alone(svc, monkeypatch, capsys, arn, pid, mode, scope, want):
    for r in ("cbpoc-svc-detector-role", "other-role", "cbpoc-svc-entry-x"):
        make_role(r)
    rec = run(detector(svc, monkeypatch, mode, scope), event(arn, pid, source_identity="alice-1"), capsys)
    assert rec["action"] == want
    assert all(inline(r) == [] for r in ("cbpoc-svc-detector-role", "other-role", "cbpoc-svc-entry-x"))


def test_breaker_permission_is_scoped_and_arm_disarm(svc):
    svc.setup()
    iam, lam = boto3.client("iam"), boto3.client("lambda", region_name="us-east-2")
    doc = iam.get_role_policy(RoleName=svc.DET_ROLE, PolicyName="cbpoc-svc-allow")["PolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    write = ["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"]
    assert doc["Statement"] == [
        {"Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"},
        {"Effect": "Allow", "Action": write + ["iam:GetRole"],
         "Resource": f"arn:aws:iam::{ACCT}:role/cbpoc-svc/cbpoc-svc-*"},
        {"Effect": "Deny", "Action": write,
         "Resource": f"arn:aws:iam::{ACCT}:role/cbpoc-svc/cbpoc-svc-detector-role"},
        {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem",
                                       "dynamodb:UpdateItem", "dynamodb:Scan"],
         "Resource": f"arn:aws:dynamodb:us-east-2:{ACCT}:table/cbpoc-svc-hops"}]
    env = lambda: lam.get_function_configuration(FunctionName=svc.DET_FUNC)["Environment"]["Variables"]
    assert env() == {"MODE": "observe", "SCOPE": "cbpoc-svc-", "EXCLUDE": "cbpoc-svc-detector-role",
                     "ROLE_PATH": "/cbpoc-svc/", "HOPS_TABLE": "cbpoc-svc-hops"}  # disarmed after setup
    # the hop rule hands the detector the CloudTrail detail, marked kind=hop
    (tgt,) = boto3.client("events", region_name="us-east-2").list_targets_by_rule(Rule=svc.HOP_RULE)["Targets"]
    assert tgt["InputTransformer"]["InputPathsMap"] == {"d": "$.detail"}
    assert json.loads(tgt["InputTransformer"]["InputTemplate"].replace("<d>", "{}")) == {"kind": "hop", "detail": {}}
    # roles people (and attackers) assume allow a source identity, so it survives a role hop;
    # the Lambda roles do not need it
    trust = lambda r: json.dumps(iam.get_role(RoleName=r)["Role"]["AssumeRolePolicyDocument"])
    assert "sts:SetSourceIdentity" in trust(svc.JEWEL_ROLE) and "sts:SetSourceIdentity" in trust(svc.DECOY_ROLE)
    assert "sts:SetSourceIdentity" not in trust(svc.DET_ROLE)
    assert any("sts:SetSourceIdentity" in json.dumps(st) for st in svc.entry_policy(ACCT))
    svc.arm()
    assert env()["MODE"] == "contain"
    svc.disarm()
    assert env()["MODE"] == "observe"
    svc.teardown()


def synthetic(sibling_refused_at=None, decoy=True, hop_blocked=True, sibhop_refused_at=None):
    """A made-up run: decoy touch at t0 + 5; detector 13 s later; Secrets Manager refuses from
    +22 s with one leak at +24 s; S3 refuses from +35 s; the stolen session's hop is refused from
    +30 s; STS keeps opening sessions until +50 s; the attack's calls refused from +25 s."""
    t0 = 1000.0
    calls = [{"t": t0 + i, "api": "x", "target": "t", "kind": "real", "error": None} for i in range(5)]
    if decoy:
        calls.append({"t": t0 + 5, "api": "GetSecretValue", "target": "decoy-secret", "kind": "decoy",
                      "error": None, "rid": "r1"})
    calls += [{"t": t0 + 10, "api": "GetSecretValue", "target": "jewel", "kind": "jewel", "error": None},
              {"t": t0 + 30, "api": "GetSecretValue", "target": "jewel", "kind": "jewel",
               "error": "AccessDeniedException"},
              {"t": t0 + 31, "api": "GetObject", "target": "o", "kind": "real", "error": "AccessDenied"}]
    rows = []
    for t in range(0, 61):
        sm = not (t >= 27 and t != 29)
        rows.append({"t": float(t), "stolen_secretsmanager": sm, "stolen_s3": t < 40,
                     "stolen_sts": t < 55, "hop_secretsmanager": not hop_blocked or t < 35,
                     "sibling_secretsmanager": t != sibling_refused_at, "sibling_s3": True,
                     "sibling_sts": True, "sibhop_secretsmanager": t != sibhop_refused_at})
    det = [{"t_lambda": t0 + 18, "t_action": t0 + 18.5, "action": "contained cbpoc-svc-deny-s"}] if decoy else []
    return {"t0": t0, "calls": calls, "polls": rows, "detector": det}


def test_summary_of_a_passing_run():
    s = load().summarize_auto(synthetic())
    assert s["ref"] == "first decoy touch"
    assert (s["detector_seen"], s["deny_written"]) == (13.0, 13.5)
    assert (s["stolen_secretsmanager_first_refusal"], s["stolen_secretsmanager_full_block"]) == (22.0, 25.0)
    assert (s["stolen_s3_first_refusal"], s["stolen_s3_full_block"]) == (35.0, 35.0)
    assert s["hop_secretsmanager_full_block"] == 30.0
    assert s["stolen_sts_full_block"] == 50.0  # reported, not required for a pass
    assert s["sibling_secretsmanager_checks"] == 61 and s["sibling_secretsmanager_refused"] == 0
    assert s["sibhop_secretsmanager_refused"] == 0 and s["sibling_sts_refused"] == 0
    assert s["stolen_blocked"] and s["pass"]
    assert (s["attacker_calls_after_decoy"], s["attacker_ok_after_decoy"], s["attacker_refused_after_decoy"]) == (4, 2, 2)
    assert (s["jewel_reads_ok_before_decoy"], s["jewel_reads_ok_after_decoy"]) == (0, 1)
    assert s["attacker_first_refused_call"] == 25.0  # first refusal after the deny was written
    assert s["worked_after_full_block"] == []


def test_summary_lists_calls_that_still_worked_after_the_block():
    a = synthetic()
    a["calls"].insert(0, {"t": 1001.5, "api": "ListObjectsV2", "target": "b", "kind": "real",
                          "error": "AccessDenied"})  # the entry role's own limit, before the deny
    a["calls"].append({"t": 1050.0, "api": "AssumeRole", "target": "jewel-role", "kind": "jewel",
                       "error": None})
    s = load().summarize_auto(a)
    assert s["attacker_first_refused_call"] == 25.0
    assert s["worked_after_full_block"] == [{"t": 45.0, "api": "AssumeRole", "target": "jewel-role",
                                             "kind": "jewel", "via": "stolen"}]
    assert s["stolen_blocked"] and s["sibling_never_refused"] and s["pass"]
    lines = load().auto_lines({"style": "explorer", "rate": 1.0, "role": "r", "session": "s",
                               "sibling": "b", "summary": s}, "f.json")
    assert any(x.startswith("role hops that still opened a session after the block: 1") for x in lines)
    assert not any(x.startswith("STILL WORKED") for x in lines)


def test_summary_fails_if_a_hop_session_stays_open_or_a_sibling_hop_is_refused():
    m = load()
    s = m.summarize_auto(synthetic(hop_blocked=False))
    assert s["hop_secretsmanager_full_block"] is None and not s["stolen_blocked"] and not s["pass"]
    s = m.summarize_auto(synthetic(sibhop_refused_at=40))
    assert s["sibhop_secretsmanager_refused"] == 1 and not s["sibling_never_refused"] and not s["pass"]


def test_summary_fails_if_the_sibling_is_ever_refused_or_nothing_was_touched():
    m = load()
    s = m.summarize_auto(synthetic(sibling_refused_at=50))
    assert s["sibling_secretsmanager_refused"] == 1 and not s["pass"]
    s = m.summarize_auto(synthetic(decoy=False))
    assert s["ref"] == "attack start" and s["deny_written"] is None and not s["pass"]
    lines = m.auto_lines({"style": "direct", "rate": 1.0, "role": "r", "session": "s", "sibling": "b",
                          "summary": s}, "f.json")
    assert any("touched no decoy" in x for x in lines)


def test_attack_auto_then_release_paths(svc, monkeypatch, capsys):
    """Plumbing only: moto delivers no event to the detector and enforces no deny. The detector is
    called by hand here, as EventBridge would, to give release() a real deny to remove."""
    svc.setup()
    for k, v in {"POLL": 0.01, "CUTOFF": 0.5, "QUIET": 0.1, "AUTO_EVERY": 0.01}.items():
        monkeypatch.setattr(svc, k, v)
    path = svc.attack_auto("explorer", rate=1000, picks=12, seed=1, cutoff=0.3, detect_wait=0, renew=True,
                           resign_check=True)
    a = json.loads(path.read_text())
    assert a["renew"] and a["renew"][0]["issued"] is True and a["renew"][0]["reads"][0][1] is True
    s = a["summary"]
    assert a["session"] != a["sibling"] and a["polls"]
    assert {"stolen_sts", "hop_secretsmanager", "sibling_sts", "sibhop_secretsmanager"} <= set(a["polls"][0])
    assert s["sibling_never_refused"] and not s["stolen_blocked"] and not s["pass"]  # moto: no deny
    assert any(c["kind"] == "decoy" for c in a["calls"])
    assert (svc.FIG / "step4_auto_explorer.txt").exists()
    g = a["resignin"]  # moto enforces no deny: the new sign-in works at once, plumbing only
    assert g["restored"] and g["first_allow"] is not None and {"old_refused_before", "old_refused_after"} <= set(g)
    kept = svc.creds_file(a["role"])
    assert kept.exists() and (kept.stat().st_mode & 0o077) == 0  # owner-only until release

    who = boto3.client("sts", region_name="us-east-2", **svc.creds_kw(
        svc.stolen_session(a["role"], a["session"]))).get_caller_identity()
    rec = run(detector(svc, monkeypatch), event(who["Arn"], who["UserId"], source_identity=a["session"]),
              capsys)
    name = rec["action"].split()[1]
    assert rec["action"] == f"contained {name} (+3 roles for hops)"  # app, jewel, decoy; not the detector
    svc.release(str(path))
    a = json.loads(path.read_text())
    assert sorted(a["release"]["removed"]) == sorted(
        f"{r}/{name}" for r in (a["role"], svc.APP_ROLE, svc.JEWEL_ROLE, svc.DECOY_ROLE))
    assert a["release"]["restored"] and a["release"]["check"] == "old stolen credentials"
    assert not kept.exists()  # release deletes the kept credentials
    assert not any(n.startswith("cbpoc-svc-deny-") for r in (svc.APP_ROLE, svc.JEWEL_ROLE, svc.DECOY_ROLE)
                   for n in inline(r))
    assert not any(r.startswith(f"role {a['role']}") for r in svc.leftovers())  # fresh role gone
    assert "undo" in (svc.FIG / "step4_auto_explorer.txt").read_text()
    svc.teardown()
    assert svc.leftovers() == []


def test_new_subcommands_dispatch(monkeypatch):
    svc, calls = load(), []
    for fn in ("warmup", "arm", "disarm", "attack_auto", "release"):
        monkeypatch.setattr(svc, fn, lambda *a, _fn=fn, **k: calls.append((_fn, a)))
    for argv in (["warmup"], ["arm"], ["disarm"], ["attack-auto", "--rate", "2", "--seed", "3"],
                 ["release", "--auto-file", "x.json"]):
        assert svc.main(argv) == 0
    assert calls == [("warmup", ()), ("arm", ()), ("disarm", ()),
                     ("attack_auto", ("explorer", 2.0, 60, 3, 600.0)), ("release", ("x.json",))]
