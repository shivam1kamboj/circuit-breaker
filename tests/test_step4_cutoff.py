"""Phase 2 step 4 (UNDO_CUTOFF=1, off by default since AWS run 5): every deny the breaker writes covers only credentials issued before it
(aws:TokenIssueTime, AWS's own "revoke older sessions" condition). So a real user wrongly caught
signs in again and works with no policy change, while the stolen credentials and every chased hop
stay blocked. Under moto: checks the written policies, evaluated with the laptop model
cbpoc.hoplink.denies; AWS enforcement and timing are measured on AWS."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("moto", reason="moto not installed (uv pip install -r requirements-dev.txt)")

from cbpoc.hoplink import Session, denies, deny_statement  # noqa: E402
from test_step4_autocontain import detector, event, inline, run, statements, svc  # noqa: E402,F401
from test_step4_hops import ENTRY, H1, JEWEL, SIB, STOLEN, arn, hop, roles_and_table  # noqa: E402

FMT = "%Y-%m-%dT%H:%M:%SZ"


def shift(iso, seconds):
    t = datetime.strptime(iso, FMT).replace(tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return t.strftime(FMT)


def session_stmt(role, name):
    return next(s for s in statements(role, name) if s["Sid"] == "Session")


def test_laptop_model_of_the_cutoff():
    st = deny_statement(Session("AROAX:alice", "r"), cutoff="2026-12-17T12:00:00Z")
    assert denies(st, "AROAX:alice", "2026-12-17T11:59:59Z")       # old credentials: blocked
    assert not denies(st, "AROAX:alice", "2026-12-17T12:00:01Z")   # signed in again: works
    assert not denies(st, "AROAX:bob", "2026-12-17T11:00:00Z")     # sibling: never
    assert denies(deny_statement(Session("AROAX:alice", "r")), "AROAX:alice", "2030-01-01T00:00:00Z")


def test_caught_session_blocked_fresh_sign_in_not(svc, monkeypatch, capsys):
    monkeypatch.setenv("UNDO_CUTOFF", "1")
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    st = session_stmt(ENTRY, "cbpoc-svc-deny-stolen")
    cut = st["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
    assert denies(st, STOLEN, shift(cut, -600))      # the stolen credentials (issued earlier)
    assert not denies(st, STOLEN, shift(cut, 60))     # same user, same session name, signed in again
    assert not denies(st, SIB, shift(cut, -600))      # sibling


def test_source_identity_statement_gets_the_cutoff_only_when_hops_are_chased(svc, monkeypatch, capsys):
    ns = detector(svc, monkeypatch)                    # no hop table: source identity is the only cover
    from test_step4_autocontain import make_role
    make_role("cbpoc-svc-entry-y")
    run(ns, event(arn("cbpoc-svc-entry-y", "s"), "AROAY:s", source_identity="alice"), capsys)
    hops = next(s for s in statements("cbpoc-svc-entry-y", "cbpoc-svc-deny-s") if s["Sid"] == "Hops")
    assert "DateLessThan" not in hops["Condition"]


def test_chased_hop_is_blocked_by_its_own_later_cutoff(svc, monkeypatch, capsys):
    monkeypatch.setenv("UNDO_CUTOFF", "1")
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)
    st = session_stmt(JEWEL, "cbpoc-svc-deny-h-x1")
    cut = st["Condition"]["DateLessThan"]["aws:TokenIssueTime"]
    assert denies(st, H1, shift(cut, -5))             # the hop opened ~5 s before the chase


def test_same_role_and_name_reopened_by_a_contained_caller_is_rechased(svc, monkeypatch, capsys):
    monkeypatch.setenv("UNDO_CUTOFF", "1")
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)
    before = set(inline(JEWEL))
    rec = run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)   # a new token for an already-contained id
    assert rec["action"].startswith("re-chased 1 session(s) (fresh cutoff)")
    assert set(inline(JEWEL)) == before                     # same policy, rewritten with a new cutoff
    rec = run(ns, hop(ENTRY, STOLEN, ENTRY, STOLEN), capsys)  # the stolen session re-opens itself
    assert rec["action"].startswith("re-chased 1 session(s)")
    assert "cbpoc-svc-deny-h-stolen" in inline(ENTRY)


def test_summary_of_the_renewing_attacker():
    """t0 = 1000 (attack start), first decoy at 1010, deny written at 1015. Tokens issued at row
    times 20 and 22 (after the deny); the first reads for 6 s, the second never; then STS refuses."""
    from test_step4_autocontain import load
    svc = load()
    rows = [{"t": 2.0, "issued": True, "reads": [[2.0, True]]},                   # before the deny
            {"t": 20.0, "issued": True, "reads": [[2.0, True], [20.0, True]]},
            {"t": 22.0, "issued": True, "reads": [[20.0, True], [22.0, False]]},
            {"t": 26.0, "issued": True, "reads": [[20.0, True], [22.0, False], [26.0, False]]},
            {"t": 28.0, "issued": "AccessDenied", "reads": [[20.0, False], [22.0, False], [26.0, False]]}]
    r = svc.summarize_renew(rows, 1000.0, 1015.0, 1010.0)
    assert r["tokens_after_deny"] == 3 and r["tokens_usable"] == 1
    assert r["usable_for_max"] == 6.0 and r["reads_ok_after_deny"] == 4  # incl. the pre-deny token at t=20
    assert r["last_read_ok"] == 16.0 and r["renewals_refused_from"] == 18.0
    assert svc.summarize_renew([], 1000.0, 1015.0, 1010.0)["tokens_after_deny"] == 0


def test_strict_by_default_no_cutoff_and_no_rechase(svc, monkeypatch, capsys):
    """Default (AWS run 5): no cutoff, so a new session with the same aws:userid is covered by the
    existing deny and nothing is rewritten when it opens."""
    roles_and_table(monkeypatch)
    ns = detector(svc, monkeypatch)
    run(ns, event(arn(ENTRY, "stolen"), STOLEN), capsys)
    st = session_stmt(ENTRY, "cbpoc-svc-deny-stolen")
    assert "DateLessThan" not in st["Condition"]
    assert denies(st, STOLEN, "2099-01-01T00:00:00Z")      # any later token of the stolen session
    run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)
    assert "DateLessThan" not in session_stmt(JEWEL, "cbpoc-svc-deny-h-x1")["Condition"]
    assert run(ns, hop(ENTRY, STOLEN, JEWEL, H1), capsys)["action"].startswith("chased 0 session(s)")
