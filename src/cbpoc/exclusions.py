"""T-005: the exclusion list. Sessions, roles and principals the breaker never blocks.

Same rule as `_excluded` in the detector Lambda (aws/step4_service.py, DETECTOR_CODE), which cannot
import this package; tests/test_exclusions_askfirst.py checks the two agree.

The list is one comma-separated string (the detector's NEVER_BLOCK setting), each entry
`<kind>:<pattern>`, the pattern a shell-style glob (`*`, `?`, `[...]`), matched case-sensitively:

  role:<role name>          never write anything on this role (no deny, no trust-policy change),
                            so none of its sessions is blocked, including ones reached by a role hop
  session:<session name>    never deny a session with this name, on any role
  principal:<id>            never deny a session whose aws:userid ("<role id>:<session name>"),
                            full ARN, or source identity matches

Example: "role:cbpoc-svc-breakglass-*,session:oncall-*,principal:alice@example.com"

An excluded session is a hole by design: the breaker neither blocks it nor follows its role hops.
That is the price of the promise "never blocked"; notes/t005_exclusions_askfirst.md states it.

Refused when configured (a typo must fail loudly, not silently protect or silently block):
unknown kind, empty pattern, and a pattern that is only wildcards (that would switch the breaker
off; use `disarm` for that).
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

KINDS = ("role", "session", "principal")


@dataclass(frozen=True)
class Rule:
    kind: str
    pattern: str

    def __str__(self) -> str:
        return f"{self.kind}:{self.pattern}"


def parse(spec: str | None) -> list[Rule]:
    """Parse a NEVER_BLOCK string. Raises ValueError on anything malformed."""
    rules = []
    for raw in (spec or "").split(","):
        entry = raw.strip()
        if not entry:
            continue
        kind, sep, pattern = entry.partition(":")
        kind, pattern = kind.strip(), pattern.strip()
        if not sep or kind not in KINDS:
            raise ValueError(f"exclusion {entry!r}: kind must be one of {KINDS}")
        if not pattern:
            raise ValueError(f"exclusion {entry!r}: empty pattern")
        if set(pattern) <= set("*?"):
            raise ValueError(f"exclusion {entry!r}: matches everything; use disarm instead")
        rules.append(Rule(kind, pattern))
    return rules


def role_excluded(rules: list[Rule], role: str) -> Rule | None:
    """The first role rule that matches `role`, else None."""
    return next((r for r in rules if r.kind == "role" and fnmatchcase(role, r.pattern)), None)


def excluded(rules: list[Rule], role: str, principal_id: str,
             arn: str | None = None, source_identity: str | None = None) -> Rule | None:
    """The first rule that protects this session, else None.

    role: the session's role name; principal_id: its aws:userid "<role id>:<session name>";
    arn, source_identity: as CloudTrail logged them (either may be unknown, e.g. for a session
    found only through a hop record)."""
    session = principal_id.split(":", 1)[1] if ":" in principal_id else principal_id
    for r in rules:
        if r.kind == "role" and fnmatchcase(role, r.pattern):
            return r
        if r.kind == "session" and fnmatchcase(session, r.pattern):
            return r
        if r.kind == "principal" and any(
                v and fnmatchcase(v, r.pattern) for v in (principal_id, arn, source_identity)):
            return r
    return None
