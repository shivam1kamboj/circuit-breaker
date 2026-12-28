#!/usr/bin/env python3
"""The ticket board for any runner (Claude Code, Antigravity, Codex, a person).

Tickets are files in control/tickets/T-NNN-*.md with a small header between two '---' lines.
This script is the only thing that changes a ticket's header, so every runner follows the same rules:

    python3 control/tools/board.py start --runner R     pick R's work and claim it (what "Resume" runs)
    python3 control/tools/board.py                      check every ticket, write control/BOARD.md
    python3 control/tools/board.py next  --runner R     what start would pick, without claiming
    python3 control/tools/board.py claim T-003 --runner R
    python3 control/tools/board.py move  T-003 review --runner R --commit abc123 --note "gate green"
    python3 control/tools/board.py note  T-003 --runner R --note "handoff: ..."
    python3 control/tools/board.py new   --title "..." --hat builder [--aws] [--priority 5]
    python3 control/tools/board.py set   T-003 --runner chat --note "why" [--depends "T-001,T-002"] [--hat h] [--priority n]   (owner only)
    python3 control/tools/board.py path  T-003          the one ticket file to edit (absolute path)
    python3 control/tools/board.py sync  --runner R     commit the board (control/, NEXT.md's status block)

Rules it enforces:
  * one active ticket per runner (finish before starting);
  * one builder at a time: product code has one writer, so two apps can share one folder;
  * the shared AWS account is leased to one ticket at a time (aws: yes and status doing);
  * the reviewer of a ticket is never a runner that worked on it (built_by lists every builder);
  * only the owner (shivam, or chat acting for him) moves backlog -> ready, or anything -> backlog;
  * a ticket can't start before the tickets it depends on are done;
  * the gate must be green on the recorded commit before a ticket enters review, before it is done, and
    before a new commit replaces the one in review. This script runs gate.sh itself (a minute or two, outside
    the lock); only the owner can close a ticket without it, from blocked;
  * at most MAX_ROUNDS (2) reviews may send a ticket back; after that the reviewer moves it to
    blocked and Shivam decides (blocked -> ready to fix again, or blocked -> done to accept).

All runners work in the one repo folder. A review checks the commit the builder recorded, in a
throwaway copy that gate.sh --commit makes and deletes, so half-finished work never affects it. Standard library only (works on macOS python3 3.9).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import subprocess
import sys
import time
from pathlib import Path

STATUSES = ["doing", "review", "ready", "blocked", "backlog", "done"]
HATS = ["builder", "auditor", "researcher", "producer"]
OWNERS = {"shivam", "chat"}  # may approve work (backlog -> ready) and change priorities
MAX_ROUNDS = 2  # review rounds that may send a ticket back; after that only Shivam decides
FIELDS = ["id", "title", "status", "hat", "priority", "owner", "built_by", "reviewer",
          "commit", "aws", "depends", "updated"]
NONE = "-"
RUNNER_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")


# --- where the board lives -------------------------------------------------------------------
def repo_root() -> Path:
    """Main checkout (not a worktree). CBPOC_ROOT overrides, for tests."""
    if os.environ.get("CBPOC_ROOT"):
        return Path(os.environ["CBPOC_ROOT"]).resolve()
    here = Path(__file__).resolve().parent
    try:
        out = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                             cwd=here, capture_output=True, text=True, check=True).stdout.strip()
        return Path(out).parent
    except Exception:
        return here.parent.parent


def lock_path(root: Path) -> Path:
    git = root / ".git"
    return (git if git.is_dir() else root / "control") / "cbpoc-board.lock"


class BoardLock:
    """Exclusive lock so two runners can't claim at the same instant. Stale after 60 s."""

    def __init__(self, root: Path):
        self.path = lock_path(root)

    def __enter__(self):
        deadline = time.time() + 15
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, f"{os.getpid()}\n".encode())
                os.close(fd)
                return self
            except FileExistsError:
                try:
                    if time.time() - self.path.stat().st_mtime > 60:
                        self.path.unlink()
                        continue
                except FileNotFoundError:
                    continue
                if time.time() > deadline:
                    sys.exit(f"board is locked by another runner ({self.path}); try again")
                time.sleep(0.3)

    def __exit__(self, *exc):
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


# --- tickets ---------------------------------------------------------------------------------
class Ticket:
    def __init__(self, path: Path):
        self.path = path
        text = path.read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
        if not m:
            raise ValueError(f"{path.name}: no header between '---' lines")
        self.meta: dict[str, str] = {}
        for line in m.group(1).splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, _, val = line.partition(":")
            val = re.sub(r"\s+#.*$", "", val).strip()
            self.meta[key.strip()] = val
        self.body = m.group(2)

    def __getitem__(self, k):
        return self.meta.get(k, NONE) or NONE

    def __setitem__(self, k, v):
        self.meta[k] = v

    @property
    def id(self):
        return self["id"]

    @property
    def deps(self):
        d = self["depends"]
        return [] if d == NONE else [x.strip() for x in d.split(",") if x.strip()]

    @property
    def builders(self):
        b = self["built_by"]
        return set() if b == NONE else {x.strip() for x in b.split(",") if x.strip()}

    def add_builder(self, r):
        if r not in self.builders:
            self["built_by"] = r if self["built_by"] == NONE else f"{self['built_by']},{r}"

    @property
    def aws(self):
        return self["aws"].lower() in ("yes", "true", "1")

    @property
    def prio(self):
        try:
            return int(self["priority"])
        except ValueError:
            return 99

    def save(self):
        keys = FIELDS + [k for k in self.meta if k not in FIELDS]
        head = "\n".join(f"{k}: {self.meta.get(k, NONE) or NONE}" for k in keys)
        self.path.write_text(f"---\n{head}\n---\n{self.body}", encoding="utf-8")

    def log(self, runner: str, text: str):
        stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        line = f"- {stamp} [{runner}] {text}"
        if "\n## Log" not in self.body:
            self.body = self.body.rstrip("\n") + "\n\n## Log\n"
        self.body = self.body.rstrip("\n") + "\n" + line + "\n"
        self["updated"] = dt.date.today().isoformat()


def load(root: Path) -> list[Ticket]:
    tdir = root / "control" / "tickets"
    return [Ticket(p) for p in sorted(tdir.glob("T-*.md"))]


def find(tickets, tid) -> Ticket:
    tid = tid.upper()
    for t in tickets:
        if t.id == tid:
            return t
    sys.exit(f"no ticket {tid}")


# --- checks ----------------------------------------------------------------------------------
def problems(tickets: list[Ticket]) -> list[str]:
    out = []
    ids = [t.id for t in tickets]
    for dup in {i for i in ids if ids.count(i) > 1}:
        out.append(f"duplicate id {dup}")
    known = set(ids)
    active: dict[str, list[str]] = {}
    for t in tickets:
        n = t.path.name
        if not t.path.name.startswith(t.id + "-"):
            out.append(f"{n}: file name must start with its id {t.id}")
        if t["status"] not in STATUSES:
            out.append(f"{n}: status '{t['status']}' not in {STATUSES}")
        if t["hat"] not in HATS:
            out.append(f"{n}: hat '{t['hat']}' not in {HATS}")
        if t["status"] == "doing" and t["owner"] == NONE:
            out.append(f"{t.id}: doing but no owner")
        if t["owner"] != NONE and t["status"] in ("doing", "review"):
            active.setdefault(t["owner"], []).append(t.id)
        if t["reviewer"] != NONE and t["reviewer"] in t.builders:
            out.append(f"{t.id}: reviewer {t['reviewer']} also built it")
        if t["status"] == "done" and t["reviewer"] == NONE:
            out.append(f"{t.id}: done without a reviewer")
        for d in t.deps:
            if d not in known:
                out.append(f"{t.id}: depends on unknown {d}")
    for runner, held in active.items():
        if len(held) > 1:
            out.append(f"{runner} holds {len(held)} tickets at once: {', '.join(held)}")
    aws = [t.id for t in tickets if t.aws and t["status"] == "doing"]
    if len(aws) > 1:
        out.append(f"AWS account leased twice: {', '.join(aws)}")
    code = [t.id for t in tickets if t["hat"] == "builder" and t["status"] == "doing"]
    if len(code) > 1:
        out.append(f"two builders at once: {', '.join(code)}")
    return out


def builder_holder(tickets):
    for t in tickets:
        if t["hat"] == "builder" and t["status"] == "doing":
            return t
    return None


def commit_ok(root, c):
    if not re.match(r"^[0-9a-f]{7,40}$", c or ""):
        return False
    r = subprocess.run(["git", "-C", str(root), "cat-file", "-e", c + "^{commit}"], capture_output=True)
    return r.returncode == 0 or not (root / ".git").exists()


def run_gate(root, commit):
    """Run gate.sh on exactly this commit; stop here if it is red. Never call this while holding BoardLock:
    it takes longer than the 60 s after which another runner treats the lock as stale."""
    if commit == NONE:
        sys.exit("no commit is recorded, so the gate has nothing to check")
    print(f"running the gate on {commit} (a minute or two) ...", flush=True)
    try:
        p = subprocess.run(["bash", str(root / "control" / "tools" / "gate.sh"), "--commit", commit], cwd=root,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           encoding="utf-8", errors="replace")
    except OSError as e:
        sys.exit(f"the gate could not run ({e}); nothing was changed")
    if p.returncode != 0:
        print("\n".join(p.stdout.splitlines()[-30:]))
        sys.exit(f"the gate is RED on {commit}; nothing was changed")


def ticket_state(t):
    return t["status"], t["owner"], t["commit"]


def still_unchanged(t, before):
    """The gate ran without the lock, so another runner may have changed the ticket meanwhile."""
    if ticket_state(t) != before:
        sys.exit(f"{t.id} changed while the gate ran; look at it and try again")


def aws_holder(tickets):
    for t in tickets:
        if t.aws and t["status"] == "doing":
            return t
    return None


def deps_done(t, tickets):
    status = {x.id: x["status"] for x in tickets}
    return all(status.get(d) == "done" for d in t.deps)


# --- board page ------------------------------------------------------------------------------
def render(root: Path, tickets: list[Ticket]) -> str:
    holder = aws_holder(tickets)
    lines = ["# Board", "",
             "Generated by `control/tools/board.py` from `control/tickets/`. Do not edit by hand.", "",
             f"**AWS account:** {'in use by ' + holder['owner'] + ' (' + holder.id + ')' if holder else 'free'}", ""]
    titles = {"doing": "Doing", "review": "Review (needs a runner that did not build it)",
              "ready": "Ready (approved by Shivam; top first)", "blocked": "Blocked",
              "backlog": "Backlog (waiting for Shivam's go)", "done": "Done (latest 10)"}
    for s in STATUSES:
        group = sorted([t for t in tickets if t["status"] == s], key=lambda t: (t.prio, t.id))
        if s == "done":
            group = sorted(group, key=lambda t: t["updated"], reverse=True)[:10]
        lines += [f"## {titles[s]}", ""]
        if not group:
            lines += ["_none_", ""]
            continue
        lines += ["| ID | Title | Hat | Owner | Built by | Reviewer | AWS | Depends |",
                  "|---|---|---|---|---|---|---|---|"]
        for t in group:
            rel = t.path.relative_to(root / "control").as_posix()
            lines.append(f"| [{t.id}]({rel}) | {t['title']} | {t['hat']} | {t['owner']} | "
                         f"{t['built_by']} | {t['reviewer']} | {'yes' if t.aws else ''} | "
                         f"{', '.join(t.deps) or ''} |")
        lines.append("")
    issues = problems(tickets)
    if issues:
        lines += ["## Problems", ""] + [f"- {p}" for p in issues] + [""]
    return "\n".join(lines)


BEGIN, END = "<!-- board-status: written by control/tools/board.py; do not edit -->", "<!-- /board-status -->"


def status_block(tickets) -> str:
    def ids(status, extra=lambda t: ""):
        g = sorted([t for t in tickets if t["status"] == status], key=lambda t: (t.prio, t.id))
        return ", ".join(t.id + extra(t) for t in g) or "none"
    h = aws_holder(tickets)
    return "\n".join([
        BEGIN,
        "**Board now:** "
        f"doing: {ids('doing', lambda t: ' (' + t['owner'] + (', AWS' if t.aws else '') + ')')} · "
        f"review: {ids('review', lambda t: '' if t['commit'] != NONE else ' (waiting for commit)')} · "
        f"ready: {ids('ready')} · backlog: {sum(t['status'] == 'backlog' for t in tickets)} · "
        f"done: {sum(t['status'] == 'done' for t in tickets)} · AWS: {h['owner'] + ' (' + h.id + ')' if h else 'free'}.",
        "Runners: run `python3 control/tools/board.py start --runner <you>`; it picks your work. "
        "Detail: `control/BOARD.md`; latest brief: `control/BRIEF_LATEST.md`.",
        END])


def update_next(root, tickets):
    """Keep a short, current status block at the top of NEXT.md (only between its markers)."""
    f = root / "NEXT.md"
    if not f.exists():
        return
    text = f.read_text(encoding="utf-8")
    block = status_block(tickets)
    if BEGIN in text and END in text:
        a, b = text.index(BEGIN), text.index(END) + len(END)
        new = text[:a] + block + text[b:]
    else:
        lines = text.split("\n", 1)
        if lines[0].startswith("# "):
            new = lines[0] + "\n\n" + block + "\n" + (lines[1] if len(lines) > 1 else "")
        else:
            new = block + "\n\n" + text
    if new != text:
        f.write_text(new, encoding="utf-8")


def write_board(root, tickets):
    (root / "control" / "BOARD.md").write_text(render(root, tickets), encoding="utf-8")
    update_next(root, tickets)


# --- commands --------------------------------------------------------------------------------
def need_runner(r):
    if not r or not RUNNER_RE.match(r):
        sys.exit("give --runner as one lowercase word: claude, antigravity, codex, shivam, ...")
    return r


def cmd_check(root, args):
    tickets = load(root)
    issues = problems(tickets)
    if not args.no_write:
        write_board(root, tickets)
    counts = {s: sum(t["status"] == s for t in tickets) for s in STATUSES}
    print("  ".join(f"{s}:{n}" for s, n in counts.items()))
    h = aws_holder(tickets)
    print(f"AWS account: {'in use by ' + h['owner'] + ' (' + h.id + ')' if h else 'free'}")
    for p in issues:
        print("PROBLEM:", p)
    return 1 if issues else 0


def plan(root, tickets, r):
    """(kind, ticket, chores) for runner r. kind: resume | review | start | None."""
    chores = [t for t in tickets if t["status"] == "review" and r in t.builders and t["commit"] == NONE]
    mine = [t for t in tickets if t["owner"] == r and t["status"] in ("doing", "review")]
    if mine:
        return "resume", mine[0], chores
    reviews = sorted([t for t in tickets if t["status"] == "review" and t["owner"] == NONE
                      and r not in t.builders and t["commit"] != NONE], key=lambda t: (t.prio, t.id))
    if reviews:
        return "review", reviews[0], chores
    aws, code = aws_holder(tickets), builder_holder(tickets)
    ready = sorted([t for t in tickets if t["status"] == "ready" and deps_done(t, tickets)
                    and not (t.aws and aws) and not (t["hat"] == "builder" and code)],
                   key=lambda t: (t.prio, t.id))
    return ("start", ready[0], chores) if ready else (None, None, chores)


def explain(kind, t, chores, r):
    for c in chores:
        print(f"FIRST  record your commit for {c.id} so it can be reviewed: "
              f"python3 control/tools/board.py note {c.id} --runner {r} --commit <hash>")
    if kind is None:
        print("NOTHING for you now: everything ready is taken or waits for Shivam's approval.")
        return
    hat = "auditor" if kind == "review" or (kind == "resume" and t["status"] == "review") else t["hat"]
    label = {"resume": "RESUME", "review": "REVIEW", "start": "START"}[kind]
    print(f"{label} {t.id}: {t['title']}")
    print(f"  hat: {hat} -> read control/playbooks/{hat}.md")
    print(f"  ticket: {t.path}")
    if hat == "auditor":
        print(f"  built by {t['built_by']}; check commit {t['commit']}: bash control/tools/gate.sh --commit {t['commit']}")
    if t.aws and hat != "auditor":
        print("  uses AWS: ask Shivam before any spending")


def cmd_next(root, args):
    r = need_runner(args.runner)
    tickets = load(root)
    kind, t, chores = plan(root, tickets, r)
    explain(kind, t, chores, r)
    waiting = [x.id for x in tickets if x["status"] == "review" and x["commit"] == NONE and r not in x.builders]
    if waiting:
        print(f"(waiting for the builder's commit before review: {', '.join(waiting)})")
    return 0


def cmd_start(root, args):
    r = need_runner(args.runner)
    with BoardLock(root):
        tickets = load(root)
        kind, t, chores = plan(root, tickets, r)
        if kind == "review":
            t["owner"], t["reviewer"] = r, r
            t.log(r, "claimed review (start)")
        elif kind == "start":
            t["status"], t["owner"] = "doing", r
            t.add_builder(r)
            t.log(r, "claimed: ready -> doing (start)" + (" (AWS lease taken)" if t.aws else ""))
        if kind in ("review", "start"):
            t.save()
            write_board(root, tickets)
    explain(kind, t, chores, r)
    return 0


def cmd_claim(root, args):
    r = need_runner(args.runner)
    with BoardLock(root):
        tickets = load(root)
        t = find(tickets, args.id)
        held = [x.id for x in tickets if x["owner"] == r and x["status"] in ("doing", "review") and x is not t]
        if held:
            sys.exit(f"{r} already holds {held[0]}: finish it or move it back to ready with a handoff note")
        if t["status"] == "ready":
            if not deps_done(t, tickets):
                sys.exit(f"{t.id} waits for {', '.join(t.deps)}")
            h = aws_holder(tickets)
            if t.aws and h:
                sys.exit(f"AWS account is leased to {h.id} ({h['owner']}); pick a laptop ticket")
            b = builder_holder(tickets)
            if t["hat"] == "builder" and b:
                sys.exit(f"{b['owner']} is building {b.id}; one builder at a time. Take a review, research or producer ticket")
            t["status"], t["owner"] = "doing", r
            t.add_builder(r)  # everyone who builds is on record, so none of them can review it
            t.log(r, "claimed: ready -> doing" + (" (AWS lease taken)" if t.aws else ""))
        elif t["status"] == "review":
            if r in t.builders:
                sys.exit(f"{r} worked on {t.id}; a different runner (or Shivam) must review it")
            if t["owner"] not in (NONE, r):
                sys.exit(f"{t.id} is already being reviewed by {t['owner']}")
            t["owner"], t["reviewer"] = r, r
            t.log(r, "claimed review")
        elif t["status"] == "doing" and t["owner"] == r:
            print(f"you already hold {t.id}")
            return 0
        else:
            sys.exit(f"{t.id} is {t['status']}" + (f" (owner {t['owner']})" if t["owner"] != NONE else "")
                     + "; only ready or review tickets can be claimed")
        t.save()
        write_board(root, tickets)
    print(f"{r} holds {t.id}: {t['title']} -> read control/playbooks/{('auditor' if t['status'] == 'review' else t['hat'])}.md")
    print(f"  edit this ticket only here: {t.path}")
    return 0


def apply_move(root, tickets, args):
    """Check the rules and change the ticket in memory. cmd_move saves it."""
    r, to = need_runner(args.runner), args.status
    t = find(tickets, args.id)
    frm = t["status"]
    owner_act = r in OWNERS
    ok = False
    if args.commit:
        if not commit_ok(root, args.commit):
            sys.exit(f"{args.commit} is not a commit in this repo")
        t["commit"] = args.commit
    if frm == "doing" and t["owner"] == r and to in ("review", "ready", "blocked"):
        if to == "review" and t["commit"] == NONE:
            sys.exit("give --commit <hash>: the reviewer checks exactly that commit")
        if to == "ready" and not args.note:
            sys.exit("moving back to ready needs a --note handoff (what is done, what is next)")
        ok = True
    elif frm == "review" and to in ("done", "ready", "blocked"):
        if r in t.builders:
            sys.exit(f"{r} worked on {t.id}; the verdict must come from another runner or Shivam")
        if t["owner"] not in (NONE, r) and not owner_act:
            sys.exit(f"{t['owner']} is reviewing {t.id}")
        if not args.note:
            sys.exit("a review verdict needs --note (PASS and what was checked, or the findings)")
        rounds = t.body.count("] review -> ready")
        if to == "ready" and rounds >= MAX_ROUNDS and not owner_act:
            sys.exit(f"{t.id} has had {rounds} review rounds already; move it to blocked with --note "
                     "(open findings and the builder's answers, one line each) so Shivam decides")
        t["reviewer"] = r
        ok = True
    elif frm == "blocked" and to == "ready" and (t["owner"] in (NONE, r) or owner_act):
        ok = True
    elif frm == "blocked" and to == "done" and owner_act:
        if not args.note:
            sys.exit("closing a blocked ticket needs --note (Shivam's decision)")
        ok = True
    elif owner_act and (to == "backlog" or (frm == "backlog" and to == "ready")):
        ok = True
    if not ok:
        sys.exit(f"{r} can't move {t.id} from {frm} to {to}" +
                 ("" if owner_act else " (approvals are Shivam's: backlog <-> ready)"))
    if to in ("review", "ready", "backlog", "done") or (frm == "review" and to == "blocked"):
        t["owner"] = NONE
    if to == "ready" and (frm == "review" or (frm == "blocked" and t["reviewer"] != NONE)):
        t["reviewer"] = NONE  # changes requested; the next review starts fresh
        t["commit"] = NONE    # the fix gets a new commit
    t["status"] = to
    return t, frm


def cmd_move(root, args):
    r = need_runner(args.runner)
    to = args.status
    if to not in STATUSES:
        sys.exit(f"status must be one of {STATUSES}")
    tickets = load(root)
    before = ticket_state(find(tickets, args.id))
    t, frm = apply_move(root, tickets, args)  # a move that breaks a rule stops here, before the slow gate
    gated = to == "review" or (frm == "review" and to == "done")
    if gated:
        run_gate(root, t["commit"])
    with BoardLock(root):
        tickets = load(root)
        still_unchanged(find(tickets, args.id), before)
        t, frm = apply_move(root, tickets, args)
        if gated:
            t.log(r, f"gate GREEN on {t['commit']}")
        msg = f"{frm} -> {to}" + (" (AWS lease released)" if t.aws and frm == "doing" else "")
        if frm == "blocked" and to == "done":
            msg += " (the owner accepted it without a gate check)"
        t.log(r, msg + (f": {args.note}" if args.note else ""))
        t.save()
        write_board(root, tickets)
    print(f"{t.id}: {frm} -> {to}")
    return 0


def apply_commit(root, t, args):
    if args.runner not in t.builders:
        sys.exit(f"only a builder of {t.id} records its commit")
    if t["status"] not in ("doing", "review"):
        sys.exit(f"{t.id} is {t['status']}; a commit is recorded only while a ticket is in doing or review")
    if not commit_ok(root, args.commit):
        sys.exit(f"{args.commit} is not a commit in this repo")
    t["commit"] = args.commit


def cmd_note(root, args):
    r = need_runner(args.runner)
    if not args.note and not args.commit:
        sys.exit("give --note or --commit")
    t = find(load(root), args.id)
    before = ticket_state(t)
    gated = bool(args.commit) and t["status"] == "review"
    if gated:
        apply_commit(root, t, args)
        run_gate(root, args.commit)
    with BoardLock(root):
        t = find(load(root), args.id)
        if args.commit:
            still_unchanged(t, before)
            apply_commit(root, t, args)
        if gated:
            t.log(r, f"gate GREEN on {args.commit}")
        t.log(r, args.note or f"commit {args.commit}")
        t.save()
    print(f"noted on {t.id}")
    return 0


TEMPLATE = """
## Goal
{goal}

## Done when
- [ ] ...

## Context
- ...

## Handoff
_What a runner picking this up next needs to know. Keep it current._

## Review
_Verdict by a runner that did not build it: PASS, or numbered findings._
"""


def cmd_new(root, args):
    r = args.runner or "chat"
    need_runner(r)
    if args.hat not in HATS:
        sys.exit(f"hat must be one of {HATS}")
    with BoardLock(root):
        tickets = load(root)
        n = max([int(t.id[2:]) for t in tickets if re.match(r"T-\d+$", t.id)] + [-1]) + 1
        tid = f"T-{n:03d}"
        slug = re.sub(r"[^a-z0-9]+", "-", args.title.lower()).strip("-")[:40]
        path = root / "control" / "tickets" / f"{tid}-{slug}.md"
        t = Ticket.__new__(Ticket)
        t.path, t.body = path, TEMPLATE.format(goal=args.title)
        t.meta = {k: NONE for k in FIELDS}
        t.meta.update(id=tid, title=args.title, status="backlog", hat=args.hat,
                      priority=str(args.priority), aws="yes" if args.aws else "no",
                      depends=args.depends or NONE)
        t.log(r, "created (backlog)")
        t.save()
        write_board(root, load(root))
    print(f"created {path.relative_to(root)}")
    return 0


def cmd_set(root, args):
    """Owner only: change what a ticket waits for, its hat or its priority, before anyone works on it."""
    r = need_runner(args.runner)
    if r not in OWNERS:
        sys.exit("only Shivam (or chat acting for him) changes a ticket's plan")
    if not args.note:
        sys.exit("give --note: why the plan changes")
    if args.hat and args.hat not in HATS:
        sys.exit(f"hat must be one of {HATS}")
    with BoardLock(root):
        tickets = load(root)
        t = find(tickets, args.id)
        if t["status"] not in ("backlog", "ready"):
            sys.exit(f"{t.id} is {t['status']}; only backlog or ready tickets can be changed")
        done = []
        for key, val in (("depends", args.depends), ("hat", args.hat), ("priority", args.priority)):
            if val is not None:
                new = ", ".join(x.strip().upper() for x in val.split(",") if x.strip(" -")) or NONE \
                    if key == "depends" else str(val)
                done.append(f"{key} {t[key]} -> {new}")
                t[key] = new
        if not done:
            sys.exit("nothing to change: give --depends, --hat or --priority")
        unknown = [d for d in t.deps if d not in {x.id for x in tickets} or d == t.id]
        if unknown:
            sys.exit(f"can't depend on {', '.join(unknown)}")
        t.log(r, f"{'; '.join(done)}: {args.note}")
        t.save()
        write_board(root, tickets)
    print(f"{t.id}: {'; '.join(done)}")
    return 0


def cmd_path(root, args):
    print(find(load(root), args.id).path)
    return 0


def cmd_sync(root, args):
    """Commit the board (control/ and NEXT.md's status block) on main."""
    r = need_runner(args.runner)
    git = ["git", "-C", str(root)]
    with BoardLock(root):
        branch = subprocess.run(git + ["symbolic-ref", "--short", "HEAD"],
                                capture_output=True, text=True).stdout.strip()
        if branch != "main":
            sys.exit(f"the main folder is on '{branch}', not main; ask Shivam")
        write_board(root, load(root))
        paths = ["control"] + (["NEXT.md"] if (root / "NEXT.md").exists() else [])
        subprocess.run(git + ["add"] + paths, check=True)
        if subprocess.run(git + ["diff", "--cached", "--quiet", "--"] + paths).returncode == 0:
            print("board already committed")
            return 0
        msg = f"board: sync by {r}" + (f" ({args.note})" if args.note else "")
        subprocess.run(git + ["commit", "-m", msg, "--"] + paths, check=True)
    print(f"committed {' and '.join(paths)} on main: {msg}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check"); c.add_argument("--no-write", action="store_true")
    n = sub.add_parser("next"); n.add_argument("--runner")
    st = sub.add_parser("start"); st.add_argument("--runner")
    c2 = sub.add_parser("claim"); c2.add_argument("id"); c2.add_argument("--runner")
    m = sub.add_parser("move"); m.add_argument("id"); m.add_argument("status")
    m.add_argument("--runner"); m.add_argument("--note", default=""); m.add_argument("--commit", default="")
    o = sub.add_parser("note"); o.add_argument("id"); o.add_argument("--runner"); o.add_argument("--note", default="")
    o.add_argument("--commit", default="")
    w = sub.add_parser("new"); w.add_argument("--title", required=True); w.add_argument("--hat", required=True)
    w.add_argument("--aws", action="store_true"); w.add_argument("--priority", type=int, default=50)
    w.add_argument("--depends", default=""); w.add_argument("--runner")
    se = sub.add_parser("set"); se.add_argument("id"); se.add_argument("--runner"); se.add_argument("--note", default="")
    se.add_argument("--depends"); se.add_argument("--hat"); se.add_argument("--priority", type=int)
    pa = sub.add_parser("path"); pa.add_argument("id")
    sy = sub.add_parser("sync"); sy.add_argument("--runner"); sy.add_argument("--note", default="")
    args = ap.parse_args(argv)
    root = repo_root()
    if args.cmd in (None, "check"):
        if args.cmd is None:
            args.no_write = False
        return cmd_check(root, args)
    return {"next": cmd_next, "start": cmd_start, "claim": cmd_claim, "move": cmd_move,
            "note": cmd_note, "new": cmd_new, "set": cmd_set, "path": cmd_path, "sync": cmd_sync}[args.cmd](root, args)


if __name__ == "__main__":
    sys.exit(main())
