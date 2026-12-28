"""Experiment C: degree-weighted min-cut and exact-DP greedy decoy allocation.

In Step 1b (`notes/step1_miss_probability.md`), unweighted `min_cut` lost to
`place_guard_jewels` on 2 of 5 narrow-early graphs by up to 9 points because a cut
node with large real out-degree k dilutes its decoys (catch rate m / (k + m)),
whereas a jewel neighbour often has k = 1.

Two mathematically grounded replacements (without changing any defaults in `world.py`):
  1. `place_weighted_cut(G, budget)`: minimum node cut weighted by each node's real
     shortest-path branching degree k_v (minimizing sum_{v in C} k_v instead of |C|),
     with decoys allocated greedily to maximize catch rate on that cut.
  2. `place_greedy_dp(G, budget)`: exact O(|V|+|E|) dynamic programming computes the
     expected miss probability M(s) of a direct attacker from every entry s, and places
     each decoy 1..budget on the node with the largest exact reduction in mean M(s).
     Because 1/(k_v + m_v) has strictly diminishing marginal returns, greedy DP directly
     optimizes expected catch rate across all entry->jewel paths.
"""

from __future__ import annotations

import networkx as nx

from cbpoc.world import ENTRY, JEWEL, jewel_distance, nodes_of


def _direct_graph_info(G: nx.DiGraph):
    """Precompute shortest-path successors and topological order (jewels first)."""
    dist = jewel_distance(G)
    jewels = set(nodes_of(G, JEWEL))
    entries = [e for e in nodes_of(G, ENTRY) if e in dist]
    # Shortest-path successors for each non-jewel node that can reach a jewel
    dir_succ: dict[str, list[str]] = {}
    for u, d in dist.items():
        if u not in jewels:
            dir_succ[u] = [v for v in G.successors(u) if dist.get(v, 10**9) == d - 1]
    # Nodes ordered by increasing distance from jewels (excluding jewels)
    order = sorted(dir_succ.keys(), key=lambda u: dist[u])
    return dist, jewels, entries, dir_succ, order


def exact_direct_catch_rate(G: nx.DiGraph, decoys: dict[str, int]) -> float:
    """Exact analytical catch rate of the `direct` attacker on G under `decoys`.

    Matches `world.catch_rate(..., direct)` exactly: starts uniformly over all ENTRY
    nodes; entries with no path to a jewel get "stuck" (catch probability 0).
    """
    _, jewels, entries, dir_succ, order = _direct_graph_info(G)
    all_entries = nodes_of(G, ENTRY)
    if not all_entries:
        return 0.0
    miss: dict[str, float] = {j: 1.0 for j in jewels}
    for u in order:
        succs = dir_succ[u]
        k = len(succs)
        m = decoys.get(u, 0)
        miss[u] = sum(miss[v] for v in succs) / (k + m)
    return sum(1.0 - miss[e] for e in entries) / len(all_entries)


def weighted_min_cut(G: nx.DiGraph) -> set[str]:
    """Minimum node cut weighted by shortest-path branching degree k_v (node-splitting max-flow)."""
    dist, jewels, entries, dir_succ, _ = _direct_graph_info(G)
    H = nx.DiGraph()
    INF = 10**9
    for u, succs in dir_succ.items():
        cap = max(1, len(succs))
        H.add_edge(f"{u}__in", f"{u}__out", capacity=cap)
        for v in succs:
            if v in jewels:
                H.add_edge(f"{u}__out", "T", capacity=INF)
            else:
                H.add_edge(f"{u}__out", f"{v}__in", capacity=INF)
    for e in entries:
        H.add_edge("S", f"{e}__in", capacity=INF)

    _, (reachable, non_reachable) = nx.minimum_cut(H, "S", "T")
    cut = set()
    for u in dir_succ:
        if f"{u}__in" in reachable and f"{u}__out" in non_reachable:
            cut.add(u)
    return cut


def _greedy_allocate_on(G: nx.DiGraph, candidates: list[str], budget: int) -> dict[str, int]:
    """Greedily place `budget` decoys among `candidates` maximizing exact direct catch rate."""
    decoys: dict[str, int] = {}
    _, jewels, entries, dir_succ, order = _direct_graph_info(G)
    if not entries or not candidates or budget <= 0:
        return decoys

    def eval_miss() -> float:
        miss: dict[str, float] = {j: 1.0 for j in jewels}
        for u in order:
            succs = dir_succ[u]
            miss[u] = sum(miss[v] for v in succs) / (len(succs) + decoys.get(u, 0))
        return sum(miss[e] for e in entries)

    for _ in range(budget):
        best_u, best_val = None, float("inf")
        for u in candidates:
            decoys[u] = decoys.get(u, 0) + 1
            val = eval_miss()
            if val < best_val:
                best_val, best_u = val, u
            decoys[u] -= 1
            if decoys[u] == 0:
                del decoys[u]
        if best_u is None:
            break
        decoys[best_u] = decoys.get(best_u, 0) + 1
    return decoys


def place_weighted_cut(G: nx.DiGraph, budget: int) -> dict[str, int]:
    """Place `budget` decoys on the degree-weighted min-cut using exact greedy allocation."""
    cut = sorted(weighted_min_cut(G))
    return _greedy_allocate_on(G, cut, budget)


def place_greedy_dp(G: nx.DiGraph, budget: int) -> dict[str, int]:
    """Place `budget` decoys across all non-jewel nodes maximizing exact direct catch rate."""
    _, _, _, dir_succ, _ = _direct_graph_info(G)
    candidates = sorted(dir_succ.keys())
    return _greedy_allocate_on(G, candidates, budget)
