"""Phase 2 step 1: following role hops from CloudTrail AssumeRole records, without source identity.

Event shape follows AWS's role-chaining example (cloudtrail-integration.html, read 2026-12-17)."""

from cbpoc.hoplink import HopTracker, Session, deny_statement, hop_from_event

ACCT = "111111111111"


def sess(role, name, rid=None):
    rid = rid or "AROA" + role.upper().replace("-", "")[:12]
    return Session(f"{rid}:{name}", role)


def arn(s: Session):
    return f"arn:aws:sts::{ACCT}:assumed-role/{s.role}/{s.principal_id.split(':', 1)[1]}"


def assume_event(parent: Session, child: Session, error=None, source_identity=None):
    d = {"eventName": "AssumeRole",
         "userIdentity": {"type": "AssumedRole", "principalId": parent.principal_id,
                          "arn": arn(parent), "accessKeyId": "ASIAEXAMPLE1"},
         "requestParameters": {"roleArn": f"arn:aws:iam::{ACCT}:role/{child.role}",
                               "roleSessionName": child.principal_id.split(":", 1)[1]}}
    if error:
        d["errorCode"] = error
    else:
        d["responseElements"] = {"assumedRoleUser": {"assumedRoleId": child.principal_id,
                                                     "arn": arn(child)},
                                 "credentials": {"accessKeyId": "ASIAEXAMPLE2"}}
        if source_identity:
            d["responseElements"]["sourceIdentity"] = source_identity
    return d


STOLEN = sess("entry", "stolen")
SIBLING = sess("entry", "colleague")
HOP1 = sess("billing-admin", "x1")
HOP2 = sess("data-reader", "x2")
SIB_HOP = sess("billing-admin", "colleague-hop")


def test_parses_aws_example_shape():
    h = hop_from_event(assume_event(STOLEN, HOP1))
    assert h.parent == STOLEN and h.child == HOP1


def test_failed_hop_is_not_a_hop():
    assert hop_from_event(assume_event(STOLEN, HOP1, error="AccessDenied")) is None


def test_other_events_ignored():
    assert hop_from_event({"eventName": "GetSecretValue"}) is None


def test_hops_before_catch_are_contained_with_it():
    t = HopTracker()
    for p, c in [(STOLEN, HOP1), (HOP1, HOP2), (SIBLING, SIB_HOP)]:
        assert t.on_hop(hop_from_event(assume_event(p, c))) == []
    got = {s.principal_id for s in t.on_catch(STOLEN)}
    assert got == {STOLEN.principal_id, HOP1.principal_id, HOP2.principal_id}


def test_sibling_and_its_hops_never_contained():
    t = HopTracker()
    t.on_hop(hop_from_event(assume_event(SIBLING, SIB_HOP)))
    t.on_catch(STOLEN)
    t.on_hop(hop_from_event(assume_event(STOLEN, HOP1)))
    assert SIBLING.principal_id not in t.contained
    assert SIB_HOP.principal_id not in t.contained


def test_hop_after_catch_is_chased():
    t = HopTracker()
    t.on_catch(STOLEN)
    assert t.on_hop(hop_from_event(assume_event(STOLEN, HOP1))) == [HOP1]
    assert t.on_hop(hop_from_event(assume_event(HOP1, HOP2))) == [HOP2]


def test_out_of_order_late_link_pulls_in_known_descendants():
    t = HopTracker()
    t.on_catch(STOLEN)
    t.on_hop(hop_from_event(assume_event(HOP1, HOP2)))  # grandchild hop arrives first
    got = t.on_hop(hop_from_event(assume_event(STOLEN, HOP1)))
    assert {s.principal_id for s in got} == {HOP1.principal_id, HOP2.principal_id}


def test_same_session_name_on_other_role_is_a_different_session():
    # attacker reuses the sibling's session name on another role: different role id, no clash
    t = HopTracker()
    fake = sess("billing-admin", "colleague")
    t.on_catch(STOLEN)
    t.on_hop(hop_from_event(assume_event(STOLEN, fake)))
    assert fake.principal_id in t.contained and SIBLING.principal_id not in t.contained


def test_cycle_is_safe_and_contains_once():
    t = HopTracker()
    back = sess("entry", "stolen-again")
    for p, c in [(STOLEN, HOP1), (HOP1, back), (back, HOP1)]:
        t.on_hop(hop_from_event(assume_event(p, c)))
    got = t.on_catch(STOLEN)
    assert len(got) == len({s.principal_id for s in got}) == 3
    assert t.on_catch(STOLEN) == []


def test_works_without_source_identity():
    # the whole point: no sourceIdentity anywhere in the events
    t = HopTracker()
    e = assume_event(STOLEN, HOP1)
    assert "sourceIdentity" not in str(e)
    t.on_catch(STOLEN)
    assert t.on_hop(hop_from_event(e)) == [HOP1]


def test_deny_names_exactly_one_session():
    st = deny_statement(HOP1)
    assert st["Condition"] == {"StringEquals": {"aws:userid": HOP1.principal_id}}
