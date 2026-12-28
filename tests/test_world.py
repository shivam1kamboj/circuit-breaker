import numpy as np
import pytest

from cbpoc.world import (
    catch_rate, direct, enumerate_at_node, explorer, jewel_guards, ladder_graph,
    layered_graph, min_cut, nodes_of, p_miss_hops, p_miss_picks, place_guard_jewels,
    place_on, place_random,
)

N = 20_000


def tol(p):  # 4 standard errors
    return 4 * np.sqrt(p * (1 - p) / N) + 1e-9


@pytest.mark.parametrize("attacker", [explorer, direct])
@pytest.mark.parametrize("k,m,j", [(3, 1, 1), (3, 1, 3), (4, 2, 2), (5, 1, 4)])
def test_case_a_hops(attacker, k, m, j):
    G, cuts = ladder_graph(j, k)
    rng = np.random.default_rng(1)
    miss = 1 - catch_rate(G, {c: m for c in cuts}, attacker, N, rng, [cuts[0]])
    p = p_miss_hops(k, m, j)
    assert abs(miss - p) < tol(p)


@pytest.mark.parametrize("k,m,j", [(5, 1, 2), (8, 2, 3), (10, 3, 4)])
def test_case_b_picks(k, m, j):
    rng = np.random.default_rng(2)
    miss = np.mean([enumerate_at_node(k, m, j, rng) for _ in range(N)])
    p = p_miss_picks(k, m, j)
    assert abs(miss - p) < tol(p)
    assert p < p_miss_hops(k, m, j)  # no repeats -> lower miss


def test_min_cut_blocks_every_path():
    G = layered_graph(seed=0)
    cut = min_cut(G)
    H = G.copy()
    H.remove_nodes_from(cut)
    jewels = set(nodes_of(G, "jewel"))
    import networkx as nx
    for e in nodes_of(G, "entry"):
        if e in H:
            assert not (nx.descendants(H, e) & jewels)


def test_min_cut_beats_random():
    G = layered_graph(seed=0)
    rng = np.random.default_rng(3)
    budget = 10
    on_cut = catch_rate(G, place_on(min_cut(G), budget), direct, 4000, rng)
    rand = np.mean([catch_rate(G, place_random(G, budget, rng), direct, 400, rng)
                    for _ in range(10)])
    assert on_cut > rand + 0.1


@pytest.mark.parametrize("kw", [{}, {"middle": (10, 3, 10)}, {"p_jewel": 0.3, "seed": 3}])
@pytest.mark.parametrize("budget", [1, 4, 7, 24])
def test_guard_jewels_only_next_to_jewels(kw, budget):
    G = layered_graph(**kw)
    jewels = set(nodes_of(G, "jewel"))
    for rng in [None, np.random.default_rng(4)]:
        dec = place_guard_jewels(G, budget, rng)
        assert sum(dec.values()) == budget
        for n in dec:
            assert n not in jewels and set(G.successors(n)) & jewels
        assert set(dec) <= jewel_guards(G)
        assert max(dec.values()) - min(dec.values()) <= 1  # spread evenly


def test_default_graph_min_cut_is_guard_set():
    # Found in Change 4: on the default graph the two placements are the same nodes.
    G = layered_graph(seed=0)
    assert min_cut(G) == jewel_guards(G)


def test_narrow_middle_min_cut_beats_guard_jewels():
    # Found in Change 4 (figures/step1b_baselines_numbers.txt): on the narrow-middle
    # graph, seed 0, budget 6, min-cut catches about 0.60 and guard-the-jewels
    # about 0.53 for the direct attacker; random about 0.20.
    G = layered_graph(middle=(10, 3, 10), seed=0)
    cut, guard = min_cut(G), jewel_guards(G)
    assert len(cut) == 3 and len(guard) == 5 and cut != guard
    rng = np.random.default_rng(6)
    b = 6
    on_cut = catch_rate(G, place_on(cut, b), direct, 10_000, rng)
    on_guard = np.mean([catch_rate(G, place_guard_jewels(G, b, rng), direct, 500, rng)
                        for _ in range(20)])
    rand = np.mean([catch_rate(G, place_random(G, b, rng), direct, 500, rng)
                    for _ in range(20)])
    assert on_cut > on_guard + 0.03  # observed gap ~0.07, SE of gap ~0.007
    assert on_guard > rand + 0.2
