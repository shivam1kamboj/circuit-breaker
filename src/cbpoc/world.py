"""Step 1, the toy world: an access graph, decoys, and two attackers.

Nodes are identities or roles. An edge u -> v means "from u you can assume v".
Decoys at a node v are fake next steps offered when the attacker leaves v.
Touching a decoy means the attacker is caught.
"""

from __future__ import annotations

from math import comb

import networkx as nx
import numpy as np

ENTRY, JEWEL = "entry", "jewel"


# ---------------------------------------------------------------- graphs

def layered_graph(n_entry=20, middle=(10, 10), n_jewels=5,
                  p_edge=0.2, p_jewel=0.08, seed=0) -> nx.DiGraph:
    """Entry identities -> middle role layers -> crown jewels, random edges.

    Few last-layer roles reach the jewels (p_jewel small), as in real accounts
    where only a handful of roles are privileged.
    """
    rng = np.random.default_rng(seed)
    sizes = [n_entry, *middle, n_jewels]
    layers = [[f"L{i}_{j}" for j in range(s)] for i, s in enumerate(sizes)]
    G = nx.DiGraph()
    for i, layer in enumerate(layers):
        kind = ENTRY if i == 0 else JEWEL if i == len(layers) - 1 else "role"
        G.add_nodes_from(layer, layer=i, kind=kind)
    for i in range(len(layers) - 1):
        src, dst = layers[i], layers[i + 1]
        p = p_jewel if i == len(layers) - 2 else p_edge
        for u in src:
            for v in dst:
                if rng.random() < p:
                    G.add_edge(u, v)
        if i < len(layers) - 2:  # every non-final node can move on
            for u in src:
                if G.out_degree(u) == 0:
                    G.add_edge(u, dst[rng.integers(len(dst))])
        for v in dst:  # every node is reachable
            if G.in_degree(v) == 0:
                G.add_edge(src[rng.integers(len(src))], v)
    return G


def ladder_graph(j: int, k: int) -> tuple[nx.DiGraph, list[str]]:
    """j cut nodes in a row, each with k real next steps that rejoin.

    Used to test case (a): the attacker makes exactly j choices that matter.
    Returns the graph and the list of cut nodes.
    """
    G = nx.DiGraph()
    cuts = [f"c{i}" for i in range(j)]
    G.add_node(cuts[0], kind=ENTRY)
    for i, c in enumerate(cuts):
        nxt = cuts[i + 1] if i + 1 < j else "jewel"
        G.add_node(nxt, kind=JEWEL if nxt == "jewel" else "role")
        for b in range(k):
            G.add_edge(c, f"b{i}_{b}")
            G.add_edge(f"b{i}_{b}", nxt)
    return G, cuts


def nodes_of(G, kind):
    return [n for n, d in G.nodes(data=True) if d.get("kind") == kind]


# ---------------------------------------------------------------- decoys

def min_cut(G: nx.DiGraph) -> set[str]:
    """Smallest set of non-jewel nodes that every entry -> jewel path crosses."""
    H = nx.DiGraph()
    jewels = set(nodes_of(G, JEWEL))
    for u, v in G.edges:
        if u not in jewels:
            H.add_edge(u, "T" if v in jewels else v)
    for e in nodes_of(G, ENTRY):
        H.add_edge("S", e)
    return set(nx.minimum_node_cut(H, "S", "T"))


def place_on(nodes, budget, rng=None) -> dict[str, int]:
    """Spread `budget` decoys as evenly as possible over `nodes`."""
    nodes = sorted(nodes)
    if rng is not None:
        rng.shuffle(nodes)
    out = {n: budget // len(nodes) for n in nodes}
    for n in nodes[: budget % len(nodes)]:
        out[n] += 1
    return {n: m for n, m in out.items() if m}


def jewel_guards(G: nx.DiGraph) -> set[str]:
    """Non-jewel nodes with a direct edge to a jewel (the obvious place to guard)."""
    jewels = set(nodes_of(G, JEWEL))
    return {u for j in jewels for u in G.predecessors(j) if u not in jewels}


def place_guard_jewels(G, budget, rng=None) -> dict[str, int]:
    """Baseline "guard the jewels": spread decoys evenly over `jewel_guards(G)`."""
    return place_on(jewel_guards(G), budget, rng)


def place_random(G, budget, rng) -> dict[str, int]:
    """Put each decoy at a uniformly random non-jewel node."""
    cand = [n for n in G if G.nodes[n].get("kind") != JEWEL]
    out: dict[str, int] = {}
    for n in rng.choice(cand, size=budget):
        out[n] = out.get(n, 0) + 1
    return out


# ---------------------------------------------------------------- attackers

def explorer(G, decoys, start, rng) -> str:
    """Random walk over unvisited next nodes plus decoys; backtracks at dead ends.

    Returns "caught", "jewel" or "stuck" (nothing left to try).
    """
    visited, stack = {start}, [start]
    while stack:
        u = stack[-1]
        real = [v for v in G.successors(u) if v not in visited]
        m = decoys.get(u, 0)
        if not real and not m:
            stack.pop()
            continue
        pick = rng.integers(len(real) + m)
        if pick >= len(real):
            return "caught"
        v = real[pick]
        if G.nodes[v].get("kind") == JEWEL:
            return "jewel"
        visited.add(v)
        stack.append(v)
    return "stuck"


def direct(G, decoys, start, rng, dist=None) -> str:
    """Attacker who knows the shortest way to a jewel.

    At each node it picks among the real steps that get closer to a jewel and
    the decoys there, which look just like real steps. Worst case for us.
    """
    if dist is None:
        dist = jewel_distance(G)
    if start not in dist:
        return "stuck"
    u = start
    while G.nodes[u].get("kind") != JEWEL:
        real = [v for v in G.successors(u) if dist.get(v, 1e9) == dist[u] - 1]
        m = decoys.get(u, 0)
        pick = rng.integers(len(real) + m)
        if pick >= len(real):
            return "caught"
        u = real[pick]
    return "jewel"


def jewel_distance(G) -> dict[str, int]:
    """Hops from each node to its nearest jewel."""
    R = G.reverse(copy=False)
    dist: dict[str, int] = {}
    for jw in nodes_of(G, JEWEL):
        for n, d in nx.single_source_shortest_path_length(R, jw).items():
            dist[n] = min(d, dist.get(n, d))
    return dist


def enumerate_at_node(k, m, j, rng) -> bool:
    """Case (b): j picks at one node, no repeats. True if no decoy was touched."""
    picks = rng.choice(k + m, size=j, replace=False)
    return bool(np.all(picks < k))


# ---------------------------------------------------------------- formulas

def p_miss_hops(k, m, j):
    """Case (a): one pick at each of j cut nodes."""
    return (k / (k + m)) ** j


def p_miss_picks(k, m, j):
    """Case (b): j picks at one node without repeats."""
    return comb(k, j) / comb(k + m, j)


# ---------------------------------------------------------------- Monte Carlo

def catch_rate(G, decoys, attacker, n_runs, rng, entries=None) -> float:
    """Fraction of runs that touch a decoy before a jewel."""
    entries = entries or nodes_of(G, ENTRY)
    kw = {"dist": jewel_distance(G)} if attacker is direct else {}
    caught = 0
    for _ in range(n_runs):
        start = entries[rng.integers(len(entries))]
        caught += attacker(G, decoys, start, rng, **kw) == "caught"
    return caught / n_runs
