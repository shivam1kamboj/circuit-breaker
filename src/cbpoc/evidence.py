"""Step 2: evidence score and the race.

A session is a stream of API calls. Each call has a type. Benign sessions and
attacker sessions draw types from different distributions, p0 and p1.

Evidence score: running log-likelihood ratio S_n = sum log p1(x_i)/p0(x_i).
Contain the session when S_n >= h. Under benign traffic exp(S_n) is a
non-negative martingale with mean 1, so P(ever contain a benign session) <= e^-h
(Ville's inequality).

Race: the attacker needs n_obj calls to reach its objective, at v calls/second.
Containment lands D seconds after the score crosses h (detection + enforcement).
Contained in time iff tau/v + D < n_obj/v, i.e. tau + v*D < n_obj.
"""

from __future__ import annotations

import numpy as np

CALL_TYPES = ["read", "write", "list", "assume_role", "get_secret", "decoy"]

# Benign: mostly reads and writes, almost never a decoy (decoys are never used for real work).
P0 = np.array([0.55, 0.20, 0.15, 0.05, 0.0499, 0.0001])
# Attacker: enumerates, hops roles, grabs secrets; sometimes touches a decoy (Step 1).
P1 = np.array([0.15, 0.05, 0.35, 0.20, 0.20, 0.05])

LLR = np.log(P1 / P0)  # evidence added by one call of each type


def sessions(p, n_sessions, n_calls, rng):
    """Call types for n_sessions sessions of n_calls each, as an int array."""
    return rng.choice(len(p), size=(n_sessions, n_calls), p=p)


def scores(calls):
    """Running evidence score S_n for each session (rows) after each call."""
    return np.cumsum(LLR[calls], axis=1)


def first_crossing(S, h):
    """Index (1-based call count) where S first reaches h; inf if never."""
    hit = S >= h
    tau = np.argmax(hit, axis=1).astype(float) + 1
    tau[~hit.any(axis=1)] = np.inf
    return tau


def false_containment_rate(h, n_sessions, n_calls, rng):
    """Fraction of benign sessions ever contained within n_calls."""
    S = scores(sessions(P0, n_sessions, n_calls, rng))
    return float(np.mean(np.isfinite(first_crossing(S, h))))


def kl(p, q):
    """Kullback-Leibler divergence D(p||q): mean evidence per attacker call."""
    return float(np.sum(p * np.log(p / q)))


def p_contained(tau, v, D, n_obj):
    """P(tau + v*D < n_obj) for detection times tau, speeds v, delays D (broadcast)."""
    tau = np.sort(tau)
    budget = n_obj - np.asarray(v) * np.asarray(D)  # calls left to detect in
    return np.searchsorted(tau, budget, side="left") / len(tau)


# ---------------------------------------------------------------------------
# Change 3: padding attack and two candidate fixes. Nothing above is changed;
# the default score is still the plain sum `scores`.
# ---------------------------------------------------------------------------

READ = CALL_TYPES.index("read")
DECOY = CALL_TYPES.index("decoy")

# Attacker that never touches a decoy: P1 with the decoy mass removed, renormalised.
P1_NO_DECOY = np.where(np.arange(len(P1)) == DECOY, 0.0, P1) / (1 - P1[DECOY])

# Fix (ii), "decoy-separate": split each call into two observations,
#   (1) decoy or not, and (2) the call type given it is not a decoy.
# The LLR of a call is the sum of the two channel LLRs (exact factorisation), and each
# channel on its own is a likelihood ratio, so exp(channel score) is a mean-1 martingale
# under P0. Harmless calls cost the decoy channel only log(0.95/0.9999) = -0.051 each,
# instead of -1.30 in the plain score.
_IS_DECOY = np.arange(len(P0)) == DECOY
LLR_DECOY_CH = np.where(_IS_DECOY, np.log(P1[DECOY] / P0[DECOY]),
                        np.log((1 - P1[DECOY]) / (1 - P0[DECOY])))
LLR_TYPE_CH = np.where(_IS_DECOY, 0.0,
                       np.log((P1 / (1 - P1[DECOY])) / (P0 / (1 - P0[DECOY]))))

VARIANTS = ("plain", "floored", "split")


def padded_attacker_calls(n_sessions, n_attack, r, rng, p=P1, pad=READ):
    """Attacker sessions: n_attack calls drawn from p, each followed by r `pad` calls.

    Returns an int array of shape (n_sessions, n_attack * (r + 1)). Attack call j
    (0-based) sits at column j * (r + 1).
    """
    calls = np.full((n_sessions, n_attack, r + 1), pad, dtype=np.int64)
    calls[:, :, 0] = sessions(p, n_sessions, n_attack, rng)
    return calls.reshape(n_sessions, -1)


def scores_floored(calls):
    """Floored (CUSUM) score W_n = max(0, W_{n-1} + evidence_n), W_0 = 0.

    Computed as W_n = S_n - min(0, S_1, ..., S_n) with S the plain score (Lindley).
    """
    S = scores(calls)
    return S - np.minimum(np.minimum.accumulate(S, axis=1), 0.0)


def scores_split(calls):
    """Decoy-channel and type-channel scores (each a plain running LLR sum)."""
    return np.cumsum(LLR_DECOY_CH[calls], axis=1), np.cumsum(LLR_TYPE_CH[calls], axis=1)


def first_crossing_variant(calls, h, variant="plain"):
    """First containment time (1-based call count; inf if never) for one score variant.

    plain:   S_n >= h.
    floored: W_n >= h.
    split:   decoy channel >= h + ln 2 OR type channel >= h + ln 2. Each channel is a
             mean-1 martingale under P0, so by Ville + union bound
             P(benign ever contained) <= 2 e^-(h + ln 2) = e^-h, the same cap as plain.
    """
    if variant == "plain":
        return first_crossing(scores(calls), h)
    if variant == "floored":
        return first_crossing(scores_floored(calls), h)
    if variant == "split":
        Sd, St = scores_split(calls)
        hh = h + np.log(2)
        return np.minimum(first_crossing(Sd, hh), first_crossing(St, hh))
    raise ValueError(f"unknown variant {variant!r}")


def p_detect_padded(h, r, n_sessions, rng, variant="plain", n_attack=50, p=P1):
    """P(score reaches h before the n_attack-th attack call), padding r reads per attack call.

    The score is checked after every call, padding included. "Before the n_attack-th attack
    call" = within the first (n_attack - 1) * (r + 1) calls, matching the strict
    tau < n_obj of `p_contained`.
    """
    calls = padded_attacker_calls(n_sessions, n_attack, r, rng, p=p)
    tau = first_crossing_variant(calls, h, variant)
    return float(np.mean(tau <= (n_attack - 1) * (r + 1)))


def false_containment_rate_variant(h, n_sessions, n_calls, rng, variant="plain", chunk=5000):
    """Fraction of benign (P0) sessions of n_calls ever contained, for one score variant.

    Runs in chunks of `chunk` sessions to bound memory. Returns (rate, standard error).
    """
    hits, done = 0, 0
    while done < n_sessions:
        m = min(chunk, n_sessions - done)
        tau = first_crossing_variant(sessions(P0, m, n_calls, rng), h, variant)
        hits += int(np.isfinite(tau).sum())
        done += m
    rate = hits / n_sessions
    return rate, float(np.sqrt(rate * (1 - rate) / n_sessions))
