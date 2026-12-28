"""Tests for control/tools/board.py.  Run:  python3 -m pytest -q control/tools

Kept out of tests/ on purpose: the product's test count stays the product's.
"""

import importlib.util
import types
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("board", Path(__file__).with_name("board.py"))
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
real_run_gate = board.run_gate


@pytest.fixture(autouse=True)
def gate(monkeypatch):
    """A stand-in for the slow gate. A commit in gate.red is red; gate.meanwhile() runs while the "gate" runs."""
    g = types.SimpleNamespace(red=set(), ran=[], meanwhile=None)

    def fake(root, commit):
        assert not board.lock_path(root).exists(), "the gate must not run inside the board lock"
        g.ran.append(commit)
        if g.meanwhile:
            g.meanwhile()
        if commit in g.red or commit == board.NONE:
            raise SystemExit(f"the gate is RED on {commit}; nothing was changed")

    monkeypatch.setattr(board, "run_gate", fake)
    return g


def ticket(root, tid, status="ready", hat="builder", aws="no", depends="-", owner="-",
           built_by="-", reviewer="-", priority="10", commit="-"):
    d = root / "control" / "tickets"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{tid}-x.md").write_text(
        f"---\nid: {tid}\ntitle: t {tid}\nstatus: {status}\nhat: {hat}\npriority: {priority}\n"
        f"owner: {owner}\nbuilt_by: {built_by}\nreviewer: {reviewer}\ncommit: {commit}\naws: {aws}\n"
        f"depends: {depends}\nupdated: -\n---\n\n## Goal\nx\n")


def run(root, monkeypatch, *argv):
    monkeypatch.setenv("CBPOC_ROOT", str(root))
    return board.main(list(argv))


def status(root, tid):
    return {t.id: t for t in board.load(root)}[tid]


def test_claim_build_review_done(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001")
    assert run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude") == 0
    assert status(tmp_path, "T-001")["status"] == "doing"
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234", "--note", "abc123")
    with pytest.raises(SystemExit):  # builder can't review own work
        run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
    with pytest.raises(SystemExit):  # verdict needs a note
        run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "antigravity")
    run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "antigravity", "--note", "PASS")
    t = status(tmp_path, "T-001")
    assert (t["status"], t["built_by"], t["reviewer"], t["owner"]) == ("done", "claude", "antigravity", "-")
    assert "## Log" in t.body and "[antigravity] review -> done: PASS" in t.body
    assert run(tmp_path, monkeypatch, "check") == 0
    assert "T-001" in (tmp_path / "control" / "BOARD.md").read_text()


def test_aws_lease_is_exclusive(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001", aws="yes")
    ticket(tmp_path, "T-002", aws="yes")
    ticket(tmp_path, "T-003", hat="researcher")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "claim", "T-002", "--runner", "codex")
    assert run(tmp_path, monkeypatch, "claim", "T-003", "--runner", "codex") == 0
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234")
    run(tmp_path, monkeypatch, "move", "T-003", "review", "--runner", "codex", "--commit", "abc1234")
    assert run(tmp_path, monkeypatch, "claim", "T-002", "--runner", "codex") == 0


def test_one_ticket_per_runner_and_deps(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001")
    ticket(tmp_path, "T-002", depends="T-001")
    ticket(tmp_path, "T-003")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "claim", "T-002", "--runner", "claude")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "claim", "T-003", "--runner", "claude")


def test_only_owner_approves(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001", status="backlog")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "claude")
    assert run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "shivam") == 0


def test_handoff_note_required_to_release(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "claude")
    run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "claude", "--note", "half done")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
    assert status(tmp_path, "T-001")["built_by"] == "claude,antigravity"  # every builder on record


def test_no_self_review_after_handover(tmp_path, monkeypatch):
    """A builds, B sends it back, B fixes it: B may not review its own fix (audit finding, 2026-12-17)."""
    ticket(tmp_path, "T-001")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
    run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "antigravity", "--note", "CHANGES: 1")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "antigravity", "--commit", "abc1234", "--note", "fixed")
    for who in ("antigravity", "claude"):
        with pytest.raises(SystemExit):
            run(tmp_path, monkeypatch, "claim", "T-001", "--runner", who)
        with pytest.raises(SystemExit):
            run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", who, "--note", "PASS")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "codex")
    assert run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "codex", "--note", "PASS") == 0


def test_path_is_absolute_in_main_checkout(tmp_path, monkeypatch, capsys):
    ticket(tmp_path, "T-001")
    run(tmp_path, monkeypatch, "path", "T-001")
    assert capsys.readouterr().out.strip() == str(tmp_path / "control" / "tickets" / "T-001-x.md")


def test_sync_commits_only_control(tmp_path, monkeypatch):
    import subprocess
    g = ["git", "-C", str(tmp_path)]
    subprocess.run(g + ["init", "-q", "-b", "main"], check=True)
    subprocess.run(g + ["config", "user.email", "t@t"], check=True)
    subprocess.run(g + ["config", "user.name", "t"], check=True)
    ticket(tmp_path, "T-001")
    (tmp_path / "work.txt").write_text("not board")
    assert run(tmp_path, monkeypatch, "sync", "--runner", "claude") == 0
    files = subprocess.run(g + ["show", "--name-only", "--format=", "HEAD"],
                           capture_output=True, text=True).stdout.split()
    assert files and all(f.startswith("control/") for f in files)


def test_next_md_status_block(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001", status="doing", owner="claude", built_by="claude", aws="yes")
    ticket(tmp_path, "T-002", status="review", built_by="claude")
    nxt = tmp_path / "NEXT.md"
    nxt.write_text("# Next\n\n## Direction (set by Shivam)\nkeep me\n")
    run(tmp_path, monkeypatch, "check")
    once = nxt.read_text()
    assert "doing: T-001 (claude, AWS)" in once and "T-002 (waiting for commit)" in once
    assert once.endswith("## Direction (set by Shivam)\nkeep me\n") and once.startswith("# Next\n")
    run(tmp_path, monkeypatch, "check")
    assert nxt.read_text() == once  # idempotent
    run(tmp_path, monkeypatch, "check", "--no-write")
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234")
    assert "doing: none" in nxt.read_text() and nxt.read_text().count("board-status:") == 1


def test_sync_includes_next_md(tmp_path, monkeypatch):
    import subprocess
    g = ["git", "-C", str(tmp_path)]
    subprocess.run(g + ["init", "-q", "-b", "main"], check=True)
    subprocess.run(g + ["config", "user.email", "t@t"], check=True)
    subprocess.run(g + ["config", "user.name", "t"], check=True)
    ticket(tmp_path, "T-001")
    (tmp_path / "NEXT.md").write_text("# Next\n")
    (tmp_path / "SESSION_LOG.md").write_text("not board")
    run(tmp_path, monkeypatch, "sync", "--runner", "claude")
    files = subprocess.run(g + ["show", "--name-only", "--format=", "HEAD"], capture_output=True, text=True).stdout.split()
    assert "NEXT.md" in files and "SESSION_LOG.md" not in files


def test_check_flags_bad_state(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001", status="doing", aws="yes", owner="claude", built_by="claude")
    ticket(tmp_path, "T-002", status="doing", aws="yes", owner="codex", built_by="codex")
    ticket(tmp_path, "T-003", status="done", built_by="claude,codex", reviewer="codex")
    ticket(tmp_path, "T-004", depends="T-099")
    monkeypatch.setenv("CBPOC_ROOT", str(tmp_path))
    issues = board.problems(board.load(tmp_path))
    text = " | ".join(issues)
    assert "leased twice" in text and "also built it" in text and "unknown T-099" in text
    assert run(tmp_path, monkeypatch, "check", "--no-write") == 1


def test_new_ticket(tmp_path, monkeypatch):
    ticket(tmp_path, "T-004")
    run(tmp_path, monkeypatch, "new", "--title", "Undo under 60 s", "--hat", "builder", "--aws")
    t = status(tmp_path, "T-005")
    assert t["status"] == "backlog" and t.aws and t.path.name == "T-005-undo-under-60-s.md"


def test_real_tickets_are_valid():
    root = Path(__file__).resolve().parents[2]
    if not (root / "control" / "tickets").is_dir():
        pytest.skip("no tickets folder")
    assert board.problems(board.load(root)) == []


def test_start_review_first_then_work(tmp_path, monkeypatch, capsys):
    ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
    ticket(tmp_path, "T-002", priority="1")
    run(tmp_path, monkeypatch, "start", "--runner", "antigravity")
    out = capsys.readouterr().out
    assert "REVIEW T-001" in out and "gate.sh --commit abc1234" in out
    run(tmp_path, monkeypatch, "start", "--runner", "claude")
    assert "START T-002" in capsys.readouterr().out
    run(tmp_path, monkeypatch, "start", "--runner", "claude")
    assert "RESUME T-002" in capsys.readouterr().out


def test_one_builder_at_a_time(tmp_path, monkeypatch, capsys):
    ticket(tmp_path, "T-001", priority="1")
    ticket(tmp_path, "T-002", priority="2")
    ticket(tmp_path, "T-003", hat="researcher", priority="3")
    run(tmp_path, monkeypatch, "start", "--runner", "claude")
    run(tmp_path, monkeypatch, "start", "--runner", "antigravity")
    assert "START T-003" in capsys.readouterr().out.split("START T-001")[-1]
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "claim", "T-002", "--runner", "codex")


def test_review_waits_for_commit_and_builder_is_told(tmp_path, monkeypatch, capsys):
    ticket(tmp_path, "T-001", status="review", built_by="claude")
    run(tmp_path, monkeypatch, "start", "--runner", "antigravity")
    assert "NOTHING" in capsys.readouterr().out
    run(tmp_path, monkeypatch, "next", "--runner", "claude")
    assert "record your commit for T-001" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "note", "T-001", "--runner", "antigravity", "--commit", "abc1234")
    run(tmp_path, monkeypatch, "note", "T-001", "--runner", "claude", "--commit", "abc1234")
    run(tmp_path, monkeypatch, "start", "--runner", "antigravity")
    assert "REVIEW T-001" in capsys.readouterr().out


def test_review_needs_commit(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude")


def test_review_rounds_capped(tmp_path, monkeypatch):
    """Two rounds of changes at most; then the reviewer escalates and Shivam decides (2026-12-17)."""
    ticket(tmp_path, "T-001")
    for n in range(2):
        run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
        run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234")
        run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
        run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "antigravity", "--note", f"CHANGES: round {n + 1}")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "claude")
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234")
    run(tmp_path, monkeypatch, "claim", "T-001", "--runner", "antigravity")
    with pytest.raises(SystemExit):  # a third send-back is refused
        run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "antigravity", "--note", "CHANGES: round 3")
    assert run(tmp_path, monkeypatch, "move", "T-001", "blocked", "--runner", "antigravity", "--note", "ESCALATE: 1 open") == 0
    t = status(tmp_path, "T-001")
    assert (t["status"], t["owner"]) == ("blocked", "-")
    with pytest.raises(SystemExit):  # only Shivam closes it
        run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "antigravity", "--note", "PASS")
    assert run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "shivam", "--note", "accept as is") == 0
    assert run(tmp_path, monkeypatch, "check") == 0


def test_only_the_owner_changes_a_plan_and_only_before_work_starts(tmp_path, monkeypatch):
    ticket(tmp_path, "T-001")
    ticket(tmp_path, "T-002", depends="T-001")
    with pytest.raises(SystemExit):  # a runner may not
        run(tmp_path, monkeypatch, "set", "T-002", "--runner", "claude", "--depends", "-", "--note", "x")
    with pytest.raises(SystemExit):  # the reason is required
        run(tmp_path, monkeypatch, "set", "T-002", "--runner", "chat", "--depends", "-")
    with pytest.raises(SystemExit):  # unknown ticket
        run(tmp_path, monkeypatch, "set", "T-002", "--runner", "chat", "--depends", "T-009", "--note", "x")
    run(tmp_path, monkeypatch, "set", "T-002", "--runner", "chat", "--depends", "-", "--hat", "researcher",
        "--priority", "3", "--note", "not needed")
    t = status(tmp_path, "T-002")
    assert (t["depends"], t["hat"], t["priority"]) == ("-", "researcher", "3")
    assert "[chat] depends T-001 -> -; hat builder -> researcher; priority 10 -> 3: not needed" in t.body
    run(tmp_path, monkeypatch, "claim", "T-002", "--runner", "claude")
    with pytest.raises(SystemExit):  # work has started
        run(tmp_path, monkeypatch, "set", "T-002", "--runner", "chat", "--priority", "1", "--note", "x")


def refused(root, monkeypatch, tid, *argv):
    """The command stops and the ticket file is byte for byte the same."""
    f = root / "control" / "tickets" / f"{tid}-x.md"
    was = f.read_bytes()
    with pytest.raises(SystemExit) as e:
        run(root, monkeypatch, *argv)
    assert f.read_bytes() == was
    return str(e.value)


def test_red_gate_refuses_review(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="doing", owner="claude", built_by="claude")
    gate.red.add("bad1234")
    assert "RED on bad1234" in refused(tmp_path, monkeypatch, "T-001", "move", "T-001", "review", "--runner", "claude",
                                       "--commit", "bad1234")
    run(tmp_path, monkeypatch, "move", "T-001", "review", "--runner", "claude", "--commit", "abc1234", "--note", "x")
    t = status(tmp_path, "T-001")
    assert (t["status"], t["commit"]) == ("review", "abc1234") and "[claude] gate GREEN on abc1234" in t.body


def test_red_gate_refuses_done(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="review", built_by="claude", commit="bad1234")
    ticket(tmp_path, "T-002", status="review", built_by="claude")  # no commit recorded: nothing to check
    gate.red.add("bad1234")
    for who in ("antigravity", "shivam"):
        assert "RED" in refused(tmp_path, monkeypatch, "T-001", "move", "T-001", "done", "--runner", who, "--note", "PASS")
        refused(tmp_path, monkeypatch, "T-002", "move", "T-002", "done", "--runner", who, "--note", "PASS")
    run(tmp_path, monkeypatch, "move", "T-001", "ready", "--runner", "antigravity", "--note", "CHANGES: gate red")
    assert status(tmp_path, "T-001")["status"] == "ready"  # sending work back needs no gate


def test_red_gate_refuses_a_new_commit_in_review(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
    ticket(tmp_path, "T-002", status="done", built_by="claude", reviewer="codex", commit="abc1234")
    gate.red.add("bad1234")
    refused(tmp_path, monkeypatch, "T-001", "note", "T-001", "--runner", "claude", "--commit", "bad1234")
    refused(tmp_path, monkeypatch, "T-002", "note", "T-002", "--runner", "claude", "--commit", "bad1234")
    run(tmp_path, monkeypatch, "note", "T-001", "--runner", "claude", "--commit", "def5678")
    t = status(tmp_path, "T-001")
    assert t["commit"] == "def5678" and "gate GREEN on def5678" in t.body


def test_owner_closes_a_blocked_ticket_without_the_gate(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="blocked", built_by="claude", reviewer="codex", commit="bad1234")
    gate.red.add("bad1234")
    run(tmp_path, monkeypatch, "move", "T-001", "done", "--runner", "shivam", "--note", "accept")
    assert gate.ran == [] and "the owner accepted it without a gate check" in status(tmp_path, "T-001").body


def test_a_move_that_breaks_a_rule_never_starts_the_gate(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
    refused(tmp_path, monkeypatch, "T-001", "move", "T-001", "done", "--runner", "claude", "--note", "PASS")
    assert gate.ran == []


def test_a_ticket_that_changed_while_the_gate_ran_is_left_alone(tmp_path, monkeypatch, gate):
    ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
    f = tmp_path / "control" / "tickets" / "T-001-x.md"
    for old, new in (("commit: abc1234", "commit: def5678"), ("owner: -", "owner: codex"), ("status: review", "status: blocked")):
        ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
        changed = f.read_text().replace(old, new)
        gate.meanwhile = lambda: f.write_text(changed)
        for argv in (("move", "T-001", "done", "--runner", "antigravity", "--note", "PASS"),
                     ("note", "T-001", "--runner", "claude", "--commit", "aaa1111")):
            ticket(tmp_path, "T-001", status="review", built_by="claude", commit="abc1234")
            with pytest.raises(SystemExit, match="changed while the gate ran"):
                run(tmp_path, monkeypatch, *argv)
            assert f.read_text() == changed


def test_the_real_gate_command(tmp_path, capsys):
    """The one place the real call runs, with a small gate.sh: exit code 0 is green, anything else is red."""
    d = tmp_path / "control" / "tools"
    d.mkdir(parents=True)
    (d / "gate.sh").write_text('echo "args: $*"; [ "$2" = abc1234 ]\n')
    real_run_gate(tmp_path, "abc1234")
    for commit in ("bad1234", "-"):
        with pytest.raises(SystemExit):
            real_run_gate(tmp_path, commit)
    assert "args: --commit bad1234" in capsys.readouterr().out
