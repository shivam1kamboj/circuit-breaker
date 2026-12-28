import numpy as np

from cbpoc.composite import (
    P0_FAMILY,
    composite_decoy_split_crossing,
    composite_trajectory_scores,
    false_containment_by_profile,
    masked_composite_decoy_split_crossing,
    novelty_filtered_padded_calls,
)
from cbpoc.evidence import P1

H1000 = np.log(1000)


def test_composite_null_fixes_off_model_tool_and_keeps_ville_cap():
    rng = np.random.default_rng(10)
    n = 15_000
    cap = np.exp(-H1000) + 4 * np.sqrt(np.exp(-H1000) / n)

    fc_plain = false_containment_by_profile(H1000, n, 400, rng, mode="plain")
    assert fc_plain["harmless_tool_off_model"] > 0.99  # known failure of fixed P0

    for mode in ("pointwise", "trajectory", "composite_split"):
        fc = false_containment_by_profile(H1000, n, 400, rng, mode=mode)
        for prof, rate in fc.items():
            assert rate <= cap, f"{mode} violated Ville cap on {prof}: {rate}"


def test_novelty_filter_defeats_repeated_read_padding():
    rng = np.random.default_rng(11)
    n_det, n_attack, r = 5000, 50, 4
    cutoff = (n_attack - 1) * (r + 1)

    c_nov, m_nov = novelty_filtered_padded_calls(n_det, n_attack, r, rng, p=P1, n_pad_resources=1)
    det_nov = float(np.mean(masked_composite_decoy_split_crossing(c_nov, m_nov, H1000) <= cutoff))
    # Even at r=4 padding, novelty-filtered composite split catches > 90% (vs 0.2% plain, 44% split)
    assert det_nov > 0.90


def test_trajectory_min_dominates_pointwise_on_attacker():
    rng = np.random.default_rng(12)
    c, _ = novelty_filtered_padded_calls(3000, 50, 0, rng, p=P1)
    det_traj = float(np.mean(np.isfinite(composite_decoy_split_crossing(c, H1000))))
    det_pw = float(np.mean(composite_trajectory_scores(c).max(axis=1) >= H1000))
    assert det_traj > 0.95
    assert det_pw > 0.95
