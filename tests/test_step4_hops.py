"""Phase 2 step 2: the detector follows role hops through AssumeRole records (no source identity)
and refuses new hops at the target roles' trust policies. Under moto: checks what is written where,
not AWS timing or enforcement (only an AWS run shows those)."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("moto", reason="moto not installed (uv pip install -r requirements-dev.txt)")
import boto3  # noqa: E402

from test_step4_autocontain import ACCT, detector, event, inline, make_role, run, statements, svc  # noqa: E402,F401

ENTRY, JEWEL, DECOY, DET = ("cbpoc-svc-entry-x", "cbpoc-svc-billing-admin",
                            "cbpoc-svc-breakglass-admin", "cbpoc-svc-detector-role")


def roles_and_table(monkeypatch):
    for r in (ENTRY, JEWEL, DECOY, DET):
        boto3.client("iam").create_role(RoleName=r, Path="/cbpoc-svc/", AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
                                                     "Action": "sts:AssumeRole"}]}))
    boto3.client("dynamodb").create_table(
        TableName="cbpoc-svc-hops", BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    monkeypatch.setenv("HOPS_TABLE", "cbpoc-svc-hops")


def arn(role, name):
    return f"arn:aws:sts::{ACCT}:assumed-role/{role}/{name}"


def hop(parent_role, parent_id, child_role, child_id, error=None):
    d = {"eventName": "AssumeRole", "requestID": "h",
         "userIdentity": {"type": "AssumedRole", "principalId": parent_id,
                          "arn": arn(parent_role, parent_id.split(":")[1])}}
    if error:
        d["errorCode"] = error
    else:
        d["responseElements"] = {"assumedRoleUser": {"assumedRoleId": child_id,
                                                     "arn": arn(child_role, child_id.split(":")[1])}}
    return {"kind": "hop", "detail": d}


def trust_deny_ids(role):
    doc = boto3.client("iam").get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    st = [s for s in doc["Statement"] if s.get("Sid") == "CbpocBreakerDenyHops"]
    return st[0]["Condition"]["StringEquals"]["aws:userid"] if st else None


STOLEN, SIB = "AROAENTRY:stolen", "AROAENTRY:colleague"
H1, H2, SIBH = "AROAJEWEL:x1", "AROADECOY:x2", "AROAJEWEL:colleague-hop"


def test_hop_before_catch_is_contained_with_it(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    assert run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)["action"] == "hop recorded"
    assert run(ns, hop(JEWEL, H1, DECOY, H2), capsys)["action"] == "hop recorded"
    assert run(ns, hop(ENTRY, SIB, JEWEL, SIBH), capsys)["action"] == "hop recorded"
    rec = run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)  # no source identity
    assert rec["action"].startswith("contained cbpoc-svc-deny-stolen (+2 hop sessions; trust deny 3 ids")
    (st,) = statements(JEWEL, "cbpoc-svc-deny-h-x1")
    assert st["Condition"]["StringEquals"] == {"aws:userid": H1}
    (st,) = statements(DECOY, "cbpoc-svc-deny-h-x2")
    assert st["Condition"]["StringEquals"] == {"aws:userid": H2}
    # the colleague and the colleague's hop: no deny, not in the trust deny
    assert "cbpoc-svc-deny-h-colleague-hop" not in inline(JEWEL)
    assert set(trust_deny_ids(JEWEL)) == {STOLEN, H1, H2}
    assert trust_deny_ids(DET) is None  # the detector's own role is never touched
    assert inline(DET) == []


def test_hop_after_catch_is_chased(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert trust_deny_ids(JEWEL) == [STOLEN]
    rec = run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)
    assert rec["kind"] == "hop" and rec["action"] == "chased 1 session(s); trust deny 2 ids"
    assert "cbpoc-svc-deny-h-x1" in inline(JEWEL)
    assert run(ns, hop(JEWEL, H1, DECOY, H2), capsys)["action"].startswith("chased 1 session(s)")
    assert run(ns, hop(ENTRY, SIB, JEWEL, SIBH), capsys)["action"] == "hop recorded"


def test_failed_hops_and_observe_mode_do_nothing(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert run(ns, hop(ENTRY, STOLEN, JEWEL, H1, error="AccessDenied"), capsys)["action"] == "skip: hop failed"
    assert "cbpoc-svc-deny-h-x1" not in inline(JEWEL)
    obs = detector(svc, monkeypatch, mode="observe")
    assert run(obs, hop(ENTRY, SIB, JEWEL, SIBH), capsys)["action"] == "hop recorded (observe)"


def test_reused_session_name_does_not_overwrite_the_source_identity_deny(svc, monkeypatch, capsys):
    """The attacker hops to the jewel role with the same session name ('stolen'). The hop session's
    deny gets its own policy name, so the source-identity deny written there stays."""
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN, source_identity="alice"), capsys)
    run(ns, hop(ENTRY, STOLEN, JEWEL, "AROAJEWEL:stolen"), capsys)
    assert {"cbpoc-svc-deny-stolen", "cbpoc-svc-deny-h-stolen"} <= set(inline(JEWEL))
    (si,) = statements(JEWEL, "cbpoc-svc-deny-stolen")
    assert si["Condition"]["StringEquals"] == {"aws:SourceIdentity": "alice"}


def test_release_clears_trust_denies_and_marks(svc, monkeypatch, capsys):
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    assert trust_deny_ids(ENTRY) == [STOLEN]
    removed = svc.clear_trust_denies() + svc.clear_contained()
    assert f"{ENTRY}/trust" in removed and "cbpoc-svc-hops/C#" + STOLEN in removed
    assert all(trust_deny_ids(r) is None for r in (ENTRY, JEWEL, DECOY))
    # the original Allow statement survives the undo
    doc = boto3.client("iam").get_role(RoleName=JEWEL)["Role"]["AssumeRolePolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    assert [s["Effect"] for s in doc["Statement"]] == ["Allow"]
