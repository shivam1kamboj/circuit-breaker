from pathlib import Path

import numpy as np

from cbpoc.evidence import P1, first_crossing, scores, sessions
from cbpoc.graduated import (
    DEFAULT_BINS,
    benign_friction_rates,
    effective_leak_time,
    load_empirical_allow_curve,
    simulate_graduated_containment,
)

ENFORCE_PATH = Path(__file__).resolve().parents[1] / "data/step3_enforce_v3.json"


def test_empirical_curve_shape_and_integral():
    edges, p_allow, counts = load_empirical_allow_curve(ENFORCE_PATH, DEFAULT_BINS)
    assert counts.sum() > 7000
    assert p_allow[0] > 0.95  # before first refusal (< 7.5 s)
    assert p_allow[-1] < 0.01  # nearly zero in 420-480 s tail (1/743 leaked)
    d_eff = effective_leak_time(edges, p_allow)
    assert 15.0 < d_eff < 45.0  # far above 7.8 s first refusal, far below 415 s full block


def test_graduated_throttling_improves_containment_over_hard_only():
    rng = np.random.default_rng(0)
    edges, p_allow, _ = load_empirical_allow_curve(ENFORCE_PATH, DEFAULT_BINS)
    S = scores(sessions(P1, 2000, 300, rng))
    tau_soft = first_crossing(S, np.log(50))
    tau_hard = first_crossing(S, np.log(1000))

    p_hard_only = simulate_graduated_containment(
        tau_soft, tau_hard, v=5.0, bin_edges=edges, p_allow=p_allow,
        rng=rng, d_detect=8.1, d_soft=0.05, alpha=1.0,
    )
    p_graduated = simulate_graduated_containment(
        tau_soft, tau_hard, v=5.0, bin_edges=edges, p_allow=p_allow,
        rng=rng, d_detect=8.1, d_soft=0.05, alpha=0.1,
    )
    assert p_hard_only < 0.05
    assert p_graduated > 0.80


def test_benign_ux_rates_respect_ville_caps():
    rng = np.random.default_rng(1)
    h_soft, h_hard = np.log(50), np.log(1000)
    soft_r, hard_r = benign_friction_rates(h_soft, h_hard, 20_000, 400, rng)
    assert soft_r <= np.exp(-h_soft) + 4 * np.sqrt(np.exp(-h_soft) / 20_000)
    assert hard_r <= np.exp(-h_hard) + 4 * np.sqrt(np.exp(-h_hard) / 20_000)
    assert hard_r < soft_r
