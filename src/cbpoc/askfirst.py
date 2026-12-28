"""T-005: ask-first mode. Alert a person, then block after N seconds unless they say no.

Simplest model. At time t_a the breaker catches a session and alerts. A person may answer:
  "no"  (do not block) at t_no,
  "yes" (block now)    at t_yes.
The breaker reads the answer every `poll` seconds and once more, with a strongly consistent read,
immediately before it would block. So, exactly:
  - the session is released iff "no" was written before the final read, and before any "yes"
    that was already read;
  - otherwise the deny is written at t_w = min(t_a + N, first poll at or after t_yes).
"yes" can only make the block earlier; silence means the block lands at t_a + N.

Same rule as `_ask_then_block` in the detector Lambda (aws/step4_service.py).

Bounds (notes/t005_exclusions_askfirst.md has the derivation):
  damage    calls the attacker makes after the first decoy touch, per service,
            <= v * (D + N)       v = attacker speed (calls/s), D = measured delay from the decoy
                                 touch to the block taking effect with no wait (detect + write + enforce)
  lockouts  expected false lockouts per month <= S * exp(-h) * q(N)
            S = sessions per month, h = detection threshold (proven, Ville, under P0), and
            q(N) = P(nobody says no within N s | a false catch) <= 1: an assumption, not measured.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

LAMBDA_MAX_S = 900.0   # AWS Lambda's longest run
ASK_MARGIN_S = 60.0    # time left after the wait for the block itself (writes and hop chase)
ASK_MAX_S = LAMBDA_MAX_S - ASK_MARGIN_S  # the longest N this design supports


def check_n(n: float) -> float:
    """N must be positive and fit in one Lambda run with margin. Longer waits need a scheduler (not built)."""
    n = float(n)
    if not (0 < n <= ASK_MAX_S) or math.isnan(n):
        raise ValueError(f"ask-first wait N={n} s: must be in (0, {ASK_MAX_S:g}] s")
    return n


def lambda_timeout(n: float) -> int:
    """Detector Lambda timeout in ask mode: the wait plus the margin."""
    return int(math.ceil(check_n(n) + ASK_MARGIN_S))


@dataclass(frozen=True)
class Outcome:
    blocked: bool
    t: float        # when the deny is written (blocked) or the "no" was read (released)
    reason: str     # "silence", "yes", "no"


def decide(t_a: float, n: float, poll: float, t_yes: float | None = None,
           t_no: float | None = None) -> Outcome:
    """What the breaker does, given when the answers were written (None = never)."""
    n = check_n(n)
    if poll <= 0:
        raise ValueError("poll must be > 0")
    due = t_a + n
    # the reads happen at t_a, t_a + poll, ... (each strictly before due), then one final read at due
    k = 0
    while True:
        t = min(t_a + k * poll, due)
        if t_no is not None and t_no <= t:
            return Outcome(False, t, "no")
        if t_yes is not None and t_yes <= t:
            return Outcome(True, t, "yes")
        if t >= due:
            return Outcome(True, due, "silence")
        k += 1


def damage_bound(v: float, d: float, n: float = 0.0) -> float:
    """Upper bound on attacker calls after the first decoy touch, per service: v * (D + N).
    n = 0 is plain contain mode (the existing v x D bound)."""
    if v < 0 or d < 0 or n < 0:
        raise ValueError("v, D, N must be >= 0")
    return v * (d + n)


def max_contained_speed(n_obj: float, tau: float, d: float, n: float = 0.0) -> float:
    """Fastest attacker stopped before the jewel: contained iff tau + v (D + N) < n_obj
    (tau = attacker calls before detection, n_obj = calls needed to reach the jewel)."""
    if d + n <= 0:
        return math.inf
    return max(0.0, (n_obj - tau) / (d + n))


def false_lockouts(sessions: float, h: float, q: float = 1.0) -> float:
    """Expected false lockouts per month <= S e^-h q, q = P(no "no" within N | false catch)."""
    if not 0.0 <= q <= 1.0:
        raise ValueError("q is a probability")
    return sessions * math.exp(-h) * q
