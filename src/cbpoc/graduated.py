"""Experiment A: graduated containment (h_soft < h_hard) with the empirical AWS leak curve.

Instead of modeling AWS IAM enforcement as a step function at D_full = 415 s,
we fit the empirical allow-probability curve p_allow(t) directly from
`data/step3_enforce_v3.json` and simulate a two-threshold breaker:
  - At S_n >= h_soft: apply soft friction (throttle speed v -> alpha * v) after
    delay D_soft (0.05 s for an inline proxy/gateway, or D_detect = 8.1 s on EventBridge).
  - At S_n >= h_hard: trigger AWS IAM deny after D_detect; subsequent calls succeed
    with probability p_allow(t - t_deny) until the leak tail reaches 0.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from cbpoc.evidence import P0, first_crossing, scores, sessions

# Default bin edges (seconds after deny API call) capturing the sharp drop around
# 7.5-8 s and the ~7 minute leak tail observed in data/step3_enforce_v3.json.
DEFAULT_BINS = np.array([
    0.0, 7.5, 10.0, 15.0, 30.0, 60.0, 90.0, 120.0,
    180.0, 240.0, 300.0, 360.0, 420.0, 480.0,
])


def load_empirical_allow_curve(
    enforce_path: str | Path,
    bin_edges: np.ndarray = DEFAULT_BINS,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Fit piecewise-constant p_allow(t) from step3_enforce_v3.json block_polls.

    Returns (bin_edges, p_allow, counts) where p_allow[i] is the pooled empirical
    fraction of allowed calls in [bin_edges[i], bin_edges[i+1]). Beyond bin_edges[-1],
    p_allow is 0.0.
    """
    trials = json.loads(Path(enforce_path).read_text())
    ts, allowed = [], []
    for tr in trials:
        for t, ok in tr["block_polls"]:
            ts.append(float(t))
            allowed.append(1.0 if ok else 0.0)
    ts_arr = np.asarray(ts, dtype=float)
    ok_arr = np.asarray(allowed, dtype=float)

    edges = np.asarray(bin_edges, dtype=float)
    probs = np.zeros(len(edges) - 1, dtype=float)
    counts = np.zeros(len(edges) - 1, dtype=int)
    for i in range(len(edges) - 1):
        mask = (ts_arr >= edges[i]) & (ts_arr < edges[i + 1])
        counts[i] = int(mask.sum())
        probs[i] = float(ok_arr[mask].mean()) if counts[i] > 0 else 0.0
    return edges, probs, counts


def effective_leak_time(bin_edges: np.ndarray, p_allow: np.ndarray) -> float:
    """Integral of p_allow(t) dt in seconds: expected successful calls per unit speed v."""
    widths = np.diff(bin_edges)
    return float(np.sum(widths * p_allow))


def _calls_by_time(t: np.ndarray, v: float, k_thr: np.ndarray, alpha: float) -> np.ndarray:
    """Number of calls (integer) completed by time t >= 0 under speed v before k_thr, alpha*v after."""
    t_thr = k_thr / v
    before = np.floor(t * v)
    after = k_thr + np.floor(np.maximum(0.0, t - t_thr) * (alpha * v))
    return np.where(t <= t_thr, before, after)


def simulate_graduated_containment(
    tau_soft: np.ndarray,
    tau_hard: np.ndarray,
    v: float,
    bin_edges: np.ndarray,
    p_allow: np.ndarray,
    rng: np.random.Generator,
    n_obj: int = 50,
    d_detect: float = 8.1,
    d_soft: float = 0.05,
    alpha: float = 0.1,
) -> float:
    """Probability an attacker is contained (< n_obj successful calls) under graduated containment.

    Exact vectorized bin-level simulation:
      - Before soft throttle lands (t_throttle = tau_soft / v + d_soft), attacker runs at speed v.
      - After t_throttle, speed drops to alpha * v (if alpha == 1.0, no throttling).
      - After hard trigger at call tau_hard, IAM deny is issued after d_detect; every call
        before t_deny succeeds, and in each bin [b_j, b_{j+1}) after t_deny each arriving call
        succeeds independently with probability p_allow[j] (exact Binomial draw per bin).
      - Contained iff total successful calls before bin_edges[-1] after t_deny is < n_obj.
    """
    tau_soft = np.asarray(tau_soft, dtype=float)
    tau_hard = np.asarray(tau_hard, dtype=float)
    n_sess = len(tau_hard)

    # Sessions that never cross h_hard or already reached n_obj before crossing h_hard fail.
    active = np.isfinite(tau_hard) & (tau_hard < n_obj)
    if not np.any(active):
        return 0.0

    ts = tau_soft[active]
    th = tau_hard[active]

    if alpha < 1.0:
        t_throttle = np.where(np.isfinite(ts), ts / v + d_soft, np.inf)
        k_thr = np.where(np.isfinite(t_throttle), np.floor(t_throttle * v), np.inf)
    else:
        k_thr = np.full_like(th, np.inf)

    # Time when call th occurs (avoid inf - inf when alpha == 1.0)
    k_thr_safe = np.where(np.isfinite(k_thr), k_thr, th)
    t_hard_trigger = np.where(
        th <= k_thr,
        th / v,
        k_thr_safe / v + (th - k_thr_safe) / (alpha * v),
    )
    t_deny = t_hard_trigger + d_detect

    # Calls completed up to t_deny all succeed
    k_at_deny = _calls_by_time(t_deny, v, k_thr, alpha)
    succ = k_at_deny.astype(np.int64)

    # Exact Binomial leaks in each bin [b_j, b_{j+1}) after t_deny
    prev_k = k_at_deny
    for j in range(len(p_allow)):
        cur_k = _calls_by_time(t_deny + bin_edges[j + 1], v, k_thr, alpha)
        n_in_bin = np.maximum(0, (cur_k - prev_k).astype(np.int64))
        pj = float(p_allow[j])
        if pj > 0.0 and np.any(n_in_bin > 0):
            succ += rng.binomial(n_in_bin, pj)
        prev_k = cur_k

    return float(np.sum(succ < n_obj) / n_sess)


def max_speed_for_target(
    tau_soft: np.ndarray,
    tau_hard: np.ndarray,
    bin_edges: np.ndarray,
    p_allow: np.ndarray,
    rng: np.random.Generator,
    target: float = 0.90,
    v_grid: np.ndarray | None = None,
    **kwargs,
) -> tuple[float, np.ndarray, np.ndarray]:
    """Evaluate containment probability over v_grid and return (max v with P >= target, v_grid, probs)."""
    if v_grid is None:
        v_grid = np.geomspace(0.02, 50.0, 30)
    probs = np.array([
        simulate_graduated_containment(tau_soft, tau_hard, float(v), bin_edges, p_allow, rng, **kwargs)
        for v in v_grid
    ])
    ok = v_grid[probs >= target]
    vmax = float(ok.max()) if len(ok) else 0.0
    return vmax, v_grid, probs


def benign_friction_rates(
    h_soft: float,
    h_hard: float,
    n_sessions: int,
    n_calls: int,
    rng: np.random.Generator,
) -> tuple[float, float]:
    """Return (soft_friction_rate, hard_containment_rate) under benign P0."""
    S = scores(sessions(P0, n_sessions, n_calls, rng))
    soft_rate = float(np.mean(np.isfinite(first_crossing(S, h_soft))))
    hard_rate = float(np.mean(np.isfinite(first_crossing(S, h_hard))))
    return soft_rate, hard_rate
