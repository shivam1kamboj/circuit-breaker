import numpy as np

from cbpoc.decoy_opt import exact_direct_catch_rate, place_greedy_dp, place_weighted_cut
from cbpoc.world import catch_rate, direct, jewel_guards, layered_graph, min_cut, place_on


def test_exact_dp_matches_monte_carlo_direct():
    rng = np.random.default_rng(0)
    G = layered_graph(seed=0)
    decoys = place_greedy_dp(G, 8)
    exact = exact_direct_catch_rate(G, decoys)
    mc = catch_rate(G, decoys, direct, 20_000, rng)
    assert abs(exact - mc) < 0.015


def test_greedy_dp_beats_or_ties_min_cut_and_guard_on_narrow_early():
    # Step 1b showed min_cut lost to guard-the-jewels on narrow-early graphs (2/5 seeds by up to 9 pts).
    for seed in range(5):
        G = layered_graph(middle=(3, 10, 10), seed=seed)
        cut, guard = min_cut(G), jewel_guards(G)
        for b in (2, 4, 8, 16):
            p_gdp = exact_direct_catch_rate(G, place_greedy_dp(G, b))
            p_mc = exact_direct_catch_rate(G, place_on(cut, b))
            p_gd = exact_direct_catch_rate(G, place_on(guard, b))
            assert p_gdp >= max(p_mc, p_gd) - 1e-9, (
                f"seed={seed}, b={b}: greedy-dp {p_gdp:.4f} < max({p_mc:.4f}, {p_gd:.4f})"
            )


def test_weighted_cut_respects_budget():
    G = layered_graph(middle=(10, 3, 10), seed=1)
    for b in (1, 4, 12):
        d = place_weighted_cut(G, b)
        assert sum(d.values()) == b
