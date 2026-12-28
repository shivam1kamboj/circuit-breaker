"""Phase 2, step 1: follow role switches (role hops) without source identity.

Source identity is opt-in (many sign-in systems may not set it), so the breaker cannot
rely on it to find the sessions a stolen session opened by switching roles. CloudTrail's
record of every AssumeRole call links the two sessions directly:

  caller   : detail.userIdentity.principalId       = "<role id>:<session name>"  (aws:userid)
  new one  : detail.responseElements.assumedRoleUser.assumedRoleId = "<role id>:<session name>"
             detail.responseElements.assumedRoleUser.arn  (gives the new session's role name)

AWS: "CloudTrail will include the full responseElements except secretAccessKey" for AssumeRole,
although it is logged as read-only; aws:userid of a role session is "role-id:role-session-name".
https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html  (read 2026-12-17)

The rule, for a session S caught on a decoy:
  1. contain S and every session reachable from S through recorded hops (hops made before the catch);
  2. afterwards, any new hop whose caller is contained has its new session contained too
     (hops made after the catch, while the deny on S is not yet honoured by STS: ~290 s in run 2).
Each contained session is denied by aws:userid on its own role, so sibling sessions of the
same role are untouched. Events may arrive out of order: a late hop A->B with A contained
also contains every already-known descendant of B.

What this does NOT cover (stated, not hidden): a hop whose AssumeRole record never reaches
the breaker (dropped or delayed event); credentials made by other means (GetSessionToken,
GetFederationToken, an IAM user key the attacker also holds).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_ASSUMED = re.compile(r"^arn:aws:sts::[0-9]+:assumed-role/([^/]+)/(.+)$")


@dataclass(frozen=True)
class Session:
    principal_id: str  # aws:userid, "<role id>:<session name>"
    role: str  # role name, where the deny policy goes

    @staticmethod
    def from_arn(principal_id: str | None, arn: str | None) -> "Session | None":
        m = _ASSUMED.match(arn or "")
        if not principal_id or ":" not in principal_id or not m:
            return None
        return Session(principal_id, m.group(1))


@dataclass(frozen=True)
class Hop:
    parent: Session
    child: Session


def hop_from_event(detail: dict) -> Hop | None:
    """The hop recorded by one CloudTrail AssumeRole event (EventBridge `detail`), or None.

    Failed calls (errorCode set, no responseElements) made no session, so they are not hops.
    Callers that are not role sessions (IAM users) are ignored here: their key is long-term and
    is contained by other means."""
    if detail.get("eventName") != "AssumeRole" or detail.get("errorCode"):
        return None
    u = detail.get("userIdentity") or {}
    user = (detail.get("responseElements") or {}).get("assumedRoleUser") or {}
    parent = Session.from_arn(u.get("principalId"), u.get("arn"))
    child = Session.from_arn(user.get("assumedRoleId"), user.get("arn"))
    if parent is None or child is None:
        return None
    return Hop(parent, child)


@dataclass
class HopTracker:
    """Remembers recorded hops and which sessions are contained."""

    children: dict[str, set[Session]] = field(default_factory=dict)
    contained: dict[str, Session] = field(default_factory=dict)

    def _reach(self, start: Session) -> list[Session]:
        """`start` and every session reachable from it through recorded hops (cycle-safe)."""
        out, seen, stack = [], set(), [start]
        while stack:
            s = stack.pop()
            if s.principal_id in seen:
                continue
            seen.add(s.principal_id)
            out.append(s)
            stack.extend(self.children.get(s.principal_id, ()))
        return out

    def _contain(self, sessions: list[Session]) -> list[Session]:
        new = [s for s in sessions if s.principal_id not in self.contained]
        for s in new:
            self.contained[s.principal_id] = s
        return new

    def on_hop(self, hop: Hop) -> list[Session]:
        """Record a hop. Returns the sessions newly to contain (empty if the caller is not contained)."""
        self.children.setdefault(hop.parent.principal_id, set()).add(hop.child)
        if hop.parent.principal_id in self.contained:
            return self._contain(self._reach(hop.child))
        return []

    def on_catch(self, caught: Session) -> list[Session]:
        """A session read a decoy. Returns it and its known descendants, newly to contain."""
        return self._contain(self._reach(caught))


def deny_statement(session: Session, cutoff: str | None = None) -> dict:
    """The deny for exactly one session: same form the breaker already uses (aws:userid).
    With a cutoff (ISO time), only credentials issued before it are denied (aws:TokenIssueTime)."""
    cond = {"StringEquals": {"aws:userid": session.principal_id}}
    if cutoff:
        cond["DateLessThan"] = {"aws:TokenIssueTime": cutoff}
    return {"Sid": "Session", "Effect": "Deny", "Action": "*", "Resource": "*", "Condition": cond}


def denies(statement: dict, userid: str, token_issue_time: str) -> bool:
    """Laptop model of how AWS applies one such deny to a request: every condition must match.
    Times are ISO-8601 UTC to the second, so string order is time order. The real enforcement
    (and its propagation delay) is measured on AWS, not here."""
    c = statement.get("Condition", {})
    if c.get("StringEquals", {}).get("aws:userid") != userid:
        return False
    cut = c.get("DateLessThan", {}).get("aws:TokenIssueTime")
    return cut is None or token_issue_time < cut
