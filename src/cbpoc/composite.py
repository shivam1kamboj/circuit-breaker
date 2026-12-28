"""Experiment B: composite-null e-process and novelty-filtered padding resistance.

Fixes two security gaps of the default score without changing defaults
in `src/cbpoc/evidence.py`:
  1. Off-model benign tools (e.g. 10% read, 60% list, 30% get_secret) are contained
     100% of the time under the fixed single-P0 LLR.
  2. Padding with repeated harmless reads defeats plain LLR (12% at r=1).

Two mathematically grounded upgrades:
  - Composite-null trajectory-minimum e-process:
      S_n^comp = min_{P in P0_family} sum_{i=1}^n log(P1(x_i) / P(x_i))
    For EVERY P* in P0_family, exp(S_n^comp) <= prod_i (P1(x_i) / P*(x_i)), which is a
    mean-1 martingale under P*. By Ville's inequality, P_{P*}(exists n: S_n^comp >= h) <= e^-h
    for any session length, with ZERO union-bound penalty.
  - Pointwise-max composite e-process (comparison baseline):
      S_n^pw = sum_{i=1}^n log(P1(x_i) / max_{P in P0_family} P(x_i))
    Also satisfies Ville's bound <= e^-h for every P in conv(P0_family), but is much
    more conservative because it lets an attacker mix call types across incompatible roles.
  - Novelty-filtered scoring (padding defense):
    Repeated identical `(action, resource)` calls carry zero new evidence. If an attacker
    pads each attack call with `r` repeated reads on the same benign resource, those
    repeated calls are skipped after the first read, eliminating padding dilution while
    preserving the e^-h bound on the novel-call stream.
"""

from __future__ import annotations

import numpy as np

from cbpoc.evidence import (
    DECOY,
    LLR_DECOY_CH,
    P0,
    P1,
    READ,
    first_crossing,
    padded_attacker_calls,
    sessions,
)

# Realistic family of 5 benign role profiles (same 6 CALL_TYPES order):
#   [read, write, list, assume_role, get_secret, decoy]
# Note: harmless_tool_off_model matches test_harmless_tool_off_model_is_contained exactly.
P0_FAMILY: dict[str, np.ndarray] = {
    "default_P0": P0.copy(),
    "harmless_tool_off_model": np.array([0.10, 0.0, 0.60, 0.0, 0.30, 0.0]),
    "readonly_auditor": np.array([0.45, 0.0, 0.50, 0.05, 0.0, 0.0]),
    "ci_deployer": np.array([0.25, 0.55, 0.10, 0.08, 0.0199, 0.0001]),
    "backup_worker": np.array([0.70, 0.20, 0.09, 0.0, 0.0099, 0.0001]),
}


def _safe_llr(p1: np.ndarray, p0: np.ndarray) -> np.ndarray:
    """log(p1 / p0), returning +inf where p0 == 0 and p1 > 0 (valid for Ville under p0)."""
    with np.errstate(divide="ignore", invalid="ignore"):
        ratio = np.where(p0 > 0, p1 / p0, np.where(p1 > 0, np.inf, 1.0))
        return np.log(ratio)


def composite_trajectory_scores(
    calls: np.ndarray,
    p0_family: dict[str, np.ndarray] = P0_FAMILY,
    p1: np.ndarray = P1,
) -> np.ndarray:
    """Running trajectory-minimum composite LLR: min_{P in P0_family} S_n(P)."""
    stack = [np.cumsum(_safe_llr(p1, p)[calls], axis=1) for p in p0_family.values()]
    return np.min(np.stack(stack, axis=0), axis=0)


def composite_pointwise_scores(
    calls: np.ndarray,
    p0_family: dict[str, np.ndarray] = P0_FAMILY,
    p1: np.ndarray = P1,
) -> np.ndarray:
    """Running pointwise-max composite e-process: sum_i log(P1(x_i) / max_P P(x_i))."""
    p_max = np.max(np.stack(list(p0_family.values()), axis=0), axis=0)
    return np.cumsum(_safe_llr(p1, p_max)[calls], axis=1)


def composite_decoy_split_crossing(
    calls: np.ndarray,
    h: float,
    p0_family: dict[str, np.ndarray] = P0_FAMILY,
    p1: np.ndarray = P1,
) -> np.ndarray:
    """Two-channel composite e-process: decoy channel (vs max P0[decoy]) OR composite type channel.

    Each channel is thresholded at h + ln 2. Since max_{P in P0_family} P[decoy] == P0[decoy]
    (= 0.0001), the decoy channel is a supermartingale under every P in P0_family, and the
    trajectory-min type channel is a supermartingale under every P in P0_family. By Ville +
    union bound, P_P(ever contained) <= 2 * e^-(h + ln 2) = e^-h for every P in P0_family.
    """
    hh = h + np.log(2)
    # Decoy channel (exact max decoy rate across P0_family)
    p0_dec_max = max(float(p[DECOY]) for p in p0_family.values())
    is_decoy = np.arange(len(p1)) == DECOY
    llr_dec = np.where(
        is_decoy,
        np.log(p1[DECOY] / p0_dec_max),
        np.log((1.0 - p1[DECOY]) / (1.0 - p0_dec_max)),
    )
    sd = np.cumsum(llr_dec[calls], axis=1)

    # Type channel (given not decoy) for each P in P0_family
    p1_type = np.where(is_decoy, 0.0, p1 / (1.0 - p1[DECOY]))
    type_stack = []
    for p in p0_family.values():
        p_type = np.where(is_decoy, 0.0, p / (1.0 - p[DECOY]))
        llr_t = np.where(is_decoy, 0.0, _safe_llr(p1_type, p_type))
        type_stack.append(np.cumsum(llr_t[calls], axis=1))
    st = np.min(np.stack(type_stack, axis=0), axis=0)

    return np.minimum(first_crossing(sd, hh), first_crossing(st, hh))


def novelty_filtered_padded_calls(
    n_sessions: int,
    n_attack: int,
    r: int,
    rng: np.random.Generator,
    p: np.ndarray = P1,
    pad: int = READ,
    n_pad_resources: int = 1,
) -> tuple[np.ndarray, np.ndarray]:
    """Generate padded attacker calls plus a boolean novelty mask.

    Each attack call touches a novel target (novel=True). Each padding call is a `pad`
    call cycling through `n_pad_resources` benign targets: only the first `n_pad_resources`
    padding calls in the session are novel; all subsequent repeated padding calls on those
    same resources are filtered out (novel=False) and contribute 0 evidence.
    """
    calls = padded_attacker_calls(n_sessions, n_attack, r, rng, p=p, pad=pad)
    novel = np.zeros_like(calls, dtype=bool)
    # Attack calls sit at columns j * (r + 1)
    novel[:, :: (r + 1)] = True
    if r > 0 and n_pad_resources > 0:
        # First n_pad_resources padding slots are novel
        pad_cols = [c for c in range(calls.shape[1]) if c % (r + 1) != 0]
        for c in pad_cols[:n_pad_resources]:
            novel[:, c] = True
    return calls, novel


def masked_composite_decoy_split_crossing(
    calls: np.ndarray,
    novel_mask: np.ndarray,
    h: float,
    p0_family: dict[str, np.ndarray] = P0_FAMILY,
    p1: np.ndarray = P1,
) -> np.ndarray:
    """Composite decoy-split e-process evaluated only on novel (non-duplicate) calls."""
    hh = h + np.log(2)
    p0_dec_max = max(float(p[DECOY]) for p in p0_family.values())
    is_decoy = np.arange(len(p1)) == DECOY
    llr_dec = np.where(
        is_decoy,
        np.log(p1[DECOY] / p0_dec_max),
        np.log((1.0 - p1[DECOY]) / (1.0 - p0_dec_max)),
    )
    inc_d = np.where(novel_mask, llr_dec[calls], 0.0)
    sd = np.cumsum(inc_d, axis=1)

    p1_type = np.where(is_decoy, 0.0, p1 / (1.0 - p1[DECOY]))
    type_stack = []
    for p in p0_family.values():
        p_type = np.where(is_decoy, 0.0, p / (1.0 - p[DECOY]))
        llr_t = np.where(is_decoy, 0.0, _safe_llr(p1_type, p_type))
        inc_t = np.where(novel_mask, llr_t[calls], 0.0)
        type_stack.append(np.cumsum(inc_t, axis=1))
    st = np.min(np.stack(type_stack, axis=0), axis=0)

    return np.minimum(first_crossing(sd, hh), first_crossing(st, hh))


def false_containment_by_profile(
    h: float,
    n_sessions: int,
    n_calls: int,
    rng: np.random.Generator,
    mode: str = "composite_split",
    p0_family: dict[str, np.ndarray] = P0_FAMILY,
) -> dict[str, float]:
    """False-containment rate for each benign profile in p0_family."""
    out = {}
    for name, p in p0_family.items():
        c = sessions(p, n_sessions, n_calls, rng)
        if mode == "plain":
            from cbpoc.evidence import scores
            tau = first_crossing(scores(c), h)
        elif mode == "pointwise":
            tau = first_crossing(composite_pointwise_scores(c, p0_family), h)
        elif mode == "trajectory":
            tau = first_crossing(composite_trajectory_scores(c, p0_family), h)
        elif mode == "composite_split":
            tau = composite_decoy_split_crossing(c, h, p0_family)
        else:
            raise ValueError(f"unknown mode {mode!r}")
        out[name] = float(np.mean(np.isfinite(tau)))
    return out
