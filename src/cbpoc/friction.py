"""Experiment H: depth-graded friction ("critical slowing down").

Every API call waits a small delay before it is served:

    delay = delta0 * min(g_max, exp(beta * max(0, S))) * (D / d)^z

S is the session's evidence score including this call, d the number of hops left to a crown
jewel from the node where the call is made, D the largest d among entries. z = 0 is flat friction
(depth ignored), beta = 0 is depth-only friction, delta0 = 0 is the plain race without friction.

A session is a list of calls. Moving along an edge of the graph, forwards or back, is one
assume_role call made at the node being left. Sessions are generated once, then any friction
setting can be applied to them. Notes and proofs: notes/expH_depth_friction.md.
"""

from __future__ import annotations

from dataclasses import dataclass

import networkx as nx
import numpy as np

from cbpoc.evidence import CALL_TYPES, LLR, P0, P1
from cbpoc.world import ENTRY, JEWEL, jewel_distance, nodes_of

ASSUME = CALL_TYPES.index("assume_role")
EPS = 0.05          # normal user: chance of a wrong step per hop
P_ADMIN = 0.02      # share of normal sessions whose home is one hop from a jewel
PAD = -1            # call type of the empty slots after a session has ended


# ---------------------------------------------------------------- the world

@dataclass(frozen=True)
class World:
    G: nx.DiGraph
    depth: dict         # hops left to a jewel; nodes with no way to a jewel count as depth D
    D: int
    starts: list        # entries from which a jewel can be reached (attackers start here)
    entries: list
    home: dict          # entry -> home role of its normal users (depth >= 2)
    admin_home: dict    # entry -> home role of its admins (depth 1), where one is reachable
    to_home: dict       # home -> {node: hops to that home}


def make_world(G, seed=0) -> World:
    """Fix one home per entry, drawn once with `seed`."""
    rng = np.random.default_rng(seed)
    dist = jewel_distance(G)
    entries = nodes_of(G, ENTRY)
    starts = [e for e in entries if e in dist]
    D = max(dist[e] for e in starts)
    depth = {u: dist.get(u, D) for u in G}
    home, admin_home = {}, {}
    for e in entries:
        roles = sorted(u for u in nx.descendants(G, e) if G.nodes[u]["kind"] != JEWEL)
        outer = [u for u in roles if depth[u] >= 2]
        inner = [u for u in roles if depth[u] == 1]
        if outer:
            home[e] = outer[rng.integers(len(outer))]
        if inner:
            admin_home[e] = inner[rng.integers(len(inner))]
    R = G.reverse(copy=False)
    to_home = {h: dict(nx.single_source_shortest_path_length(R, h))
               for h in {*home.values(), *admin_home.values()}}
    return World(G, depth, D, starts, [e for e in entries if e in home], home, admin_home, to_home)


def _next_steps(w: World, u, home):
    """Successors of u that lead towards home, and the others."""
    dist = w.to_home[home]
    right = [v for v in w.G.successors(u) if u in dist and dist.get(v, 1e9) == dist[u] - 1]
    return right, [v for v in w.G.successors(u) if v not in right]


def move_llr(w: World, u, v, home, came_from=None) -> float:
    """Evidence in one graph move u -> v: ln q_attacker(v|u) / q_normal(v|u).

    Attacker model: any successor of u, or one step back, equally likely. Normal model: a step
    towards home with probability 1 - EPS, a wrong step with probability EPS, which is then
    undone. Moves the normal user never makes are scored as if it made them with probability
    EPS / (number of successors), so they add about ln(1/EPS) = 3, not infinity.
    """
    k = w.G.out_degree(u)
    q_att = 1.0 / (k + (came_from is not None))
    unexpected = EPS / max(k, 1)
    if u not in w.to_home[home]:                # off the way home: the normal user steps back
        q_norm = 1.0 if v == came_from else unexpected
    elif u == home or v == came_from:
        q_norm = unexpected
    else:
        right, wrong = _next_steps(w, u, home)
        eps = EPS if wrong else 0.0
        q_norm = (1 - eps) / len(right) if v in right else eps / len(wrong)
    return float(np.log(q_att / q_norm))


# ---------------------------------------------------------------- sessions

@dataclass
class Sessions:
    """n sessions of up to L calls, as (n, L) arrays. Slots after the last call have type PAD."""
    types: np.ndarray   # call type
    move: np.ndarray    # move evidence (move_llr); nan where the call is not a graph move
    depth: np.ndarray   # depth of the node where the call is made
    admin: np.ndarray   # (n,) normal user with a depth-1 home

    @property
    def live(self):
        return self.types != PAD


def _pack(rows, D, admin=None) -> Sessions:
    """rows: one list of (type, move, depth) per session."""
    n, L = len(rows), max(len(r) for r in rows)
    types = np.full((n, L), PAD, dtype=np.int64)
    move, depth = np.full((n, L), np.nan), np.full((n, L), D, dtype=np.int64)
    for i, r in enumerate(rows):
        t, m, d = zip(*r)
        types[i, :len(r)], move[i, :len(r)], depth[i, :len(r)] = t, m, d
    return Sessions(types, move, depth, np.zeros(n, bool) if admin is None else np.asarray(admin))


def normal_walk(w: World, entry, home, rng):
    """Calls of the walk from entry to home: list of (type, move evidence, depth)."""
    out, u, prev = [], entry, None
    while u != home:
        right, wrong = _next_steps(w, u, home)
        if wrong and rng.random() < EPS:        # one wrong step, undone at once
            x = wrong[rng.integers(len(wrong))]
            out.append((ASSUME, move_llr(w, u, x, home, prev), w.depth[u]))
            out.append((ASSUME, move_llr(w, x, u, home, u), w.depth[x]))
            continue
        v = right[rng.integers(len(right))]
        out.append((ASSUME, move_llr(w, u, v, home, prev), w.depth[u]))
        prev, u = u, v
    return out


def normal_sessions(w: World, n, n_calls, rng, p_admin=P_ADMIN) -> Sessions:
    """Normal users: walk to the home node, then work there with calls drawn from P0."""
    admin = rng.random(n) < p_admin
    with_admin = [e for e in w.entries if e in w.admin_home]
    types = rng.choice(len(P0), size=(n, n_calls), p=P0)
    move, depth = np.full((n, n_calls), np.nan), np.empty((n, n_calls), dtype=np.int64)
    for i in range(n):
        pool, homes = (with_admin, w.admin_home) if admin[i] else (w.entries, w.home)
        e = pool[rng.integers(len(pool))]
        walk = normal_walk(w, e, homes[e], rng)[:n_calls]
        k = len(walk)
        depth[i] = w.depth[homes[e]]
        types[i, :k], move[i, :k], depth[i, :k] = zip(*walk)
    return Sessions(types, move, depth, admin)


def attacker_sessions(w: World, n, kind, c, rng, p=P1) -> Sessions:
    """Attackers that make c calls from p at each new node, then move, until they reach a jewel.

    kind "direct" takes a shortest way to a jewel; "explorer" picks any unvisited successor and
    steps back at dead ends (the same rules as `cbpoc.world.direct` and `explorer`, no decoys).
    The session uses the stolen identity of a normal user of its entry, so moves are scored
    against that user's home. The last call of a session is the move into the jewel.
    """
    starts = [e for e in w.starts if e in w.home]
    enum = lambda u: [(t, np.nan, w.depth[u]) for t in rng.choice(len(p), size=c, p=p)]
    rows = []
    for _ in range(n):
        e = starts[rng.integers(len(starts))]
        home, stack, visited = w.home[e], [e], {e}
        row = enum(e)
        while True:
            u, prev = stack[-1], stack[-2] if len(stack) > 1 else None
            if kind == "direct":
                nxt = [v for v in w.G.successors(u) if w.depth[v] == w.depth[u] - 1]
            elif kind == "explorer":
                nxt = [v for v in w.G.successors(u) if v not in visited]
            else:
                raise ValueError(f"unknown attacker {kind!r}")
            v = nxt[rng.integers(len(nxt))] if nxt else prev
            row.append((ASSUME, move_llr(w, u, v, home, prev), w.depth[u]))
            if w.G.nodes[v]["kind"] == JEWEL:
                break
            if nxt:
                stack.append(v)
                visited.add(v)
                row += enum(v)
            else:
                stack.pop()
        rows.append(row)
    return _pack(rows, w.D)


# ---------------------------------------------------------------- score

def score(s: Sessions, kind="H2") -> np.ndarray:
    """Running evidence score after each call.

    H1: call types only, the existing LLR on every call.
    H2: the same, but a graph move is scored by where it goes (move_llr) instead of by its type.
    """
    x = np.append(LLR, 0.0)[s.types]            # PAD = -1 picks the appended 0
    if kind == "H2":
        x = np.where(np.isnan(s.move), x, s.move)
    elif kind != "H1":
        raise ValueError(f"unknown score {kind!r}")
    return np.cumsum(x, axis=1)


# ---------------------------------------------------------------- friction and the race

@dataclass(frozen=True)
class Friction:
    delta0: float = 0.0     # seconds
    beta: float = 0.0
    z: float = 0.0
    g_max: float = np.inf

    def delay(self, S, depth, D):
        g = np.minimum(self.g_max, np.exp(np.minimum(self.beta * np.maximum(0.0, S), 700)))
        return self.delta0 * g * (D / depth) ** self.z


def friction_cost(s: Sessions, S, fr: Friction, D):
    """(total added delay, largest single delay) per session, in seconds."""
    d = np.where(s.live, fr.delay(S, s.depth, D), 0.0)
    return d.sum(axis=1), d.max(axis=1)


@dataclass
class Race:
    t_jewel: np.ndarray     # time at which the jewel is reached if nobody stops the session
    t_cross: np.ndarray     # time at which the score first reaches h (inf if never)
    added: np.ndarray       # total friction delay
    largest: np.ndarray     # largest single delay

    def contained(self, t_contain):
        """True where the hard deny, effective t_contain after the crossing, beats the attacker."""
        return self.t_cross + t_contain < self.t_jewel


def race(s: Sessions, S, fr: Friction, D, v, h) -> Race:
    """Attacker sessions at native speed v calls/s. The crossing call counts once it is served."""
    d = np.where(s.live, fr.delay(S, s.depth, D), 0.0)
    t = np.cumsum(np.where(s.live, 1.0 / v, 0.0) + d, axis=1)
    hit = (S >= h) & s.live
    t_cross = np.where(hit.any(axis=1), t[np.arange(len(t)), hit.argmax(axis=1)], np.inf)
    return Race(t[:, -1], t_cross, d.sum(axis=1), d.max(axis=1))


# ---------------------------------------------------------------- formulas (direct attacker, H1)

def direct_time_closed_form(fr: Friction, D, c, v, average="typical"):
    """Closed form for the direct attacker's time to the jewel: one geometric series per ring.

    T = D (c + 1) / v + delta0 * sum_{d=D..1} (D/d)^z * A^(D-d) * (a + ... + a^c + A),
    with a the growth of exp(beta S) in one enumeration call and A = a^c 4^beta the growth in one
    ring (c calls and one assume_role move, which adds ln 4).

    average="typical": a = exp(beta KL), the mean score put in the exponent (estimates the median).
    average="mean":    a = E[exp(beta LLR)], the exact average of exp(beta S).
    Both ignore the cap g_max and the floor max(0, S).
    """
    if average == "typical":
        a = np.exp(fr.beta * np.sum(P1 * LLR))
    else:
        a = np.sum(P1 * np.exp(fr.beta * LLR))
    A = a ** c * np.exp(fr.beta * LLR[ASSUME])
    ring = (c if np.isclose(a, 1.0) else a * (a ** c - 1) / (a - 1)) + A
    total = sum((D / d) ** fr.z * A ** (D - d) for d in range(D, 0, -1))
    return D * (c + 1) / v + fr.delta0 * ring * total


def direct_time_exact(fr: Friction, D, c, v, step=0.002):
    """Mean time to the jewel for the direct attacker, cap and floor included.

    Follows the distribution of S call by call on a grid of `step` nats (numerical, no sampling).
    """
    shift = np.rint(LLR / step).astype(int)
    n_max = D * (c + 1)
    lo, hi = n_max * shift.min(), n_max * shift.max()
    x = np.arange(lo, hi + 1) * step
    pmf = np.zeros(len(x))
    pmf[-lo] = 1.0
    t = 0.0
    for d in range(D, 0, -1):
        for i in range(c + 1):
            if i < c:
                pmf = sum(p * np.roll(pmf, k) for p, k in zip(P1, shift))
            else:
                pmf = np.roll(pmf, shift[ASSUME])
            t += 1.0 / v + float(pmf @ fr.delay(x, d, D))
    return t


# ---------------------------------------------------------------- fair comparison of designs

MAX_DELAY = 60.0        # seconds; a longer single delay is a denial (usual client read timeout)
BUDGET = 0.95           # seconds; tuning target for the normal-user p95 (the limit is 1.0)
BETAS = (0.25, 0.5, 0.75, 0.95)                     # < 1: see the tail bound in the note
ZS = (0.5, 1, 2, 3, 4, 6, 8, 10, 12, 14)
DESIGNS = {                                         # name -> (beta grid, z grid)
    "flat score": (BETAS, (0,)),
    "depth only": ((0,), ZS),
    "depth x score": (BETAS, ZS),
}


def with_max_delay(delta0, beta, z, D) -> Friction:
    """Friction whose largest possible single delay is MAX_DELAY; this fixes g_max."""
    delta0 = min(delta0, MAX_DELAY / D ** z)
    return Friction(delta0, beta, z, MAX_DELAY / (delta0 * D ** z))


class NormalCost:
    """p95 of the normal-user cost per unit delta0, for many (beta, z) on the same sessions."""

    def __init__(self, s: Sessions, S, D):
        self.s, self.S, self.D, self._g = s, np.maximum(S, 0.0), D, {}

    def p95(self, beta, z):
        if beta not in self._g:                     # sum of g over the calls made at each depth
            g = np.exp(beta * self.S) * self.s.live
            self._g[beta] = np.stack([(g * (self.s.depth == d)).sum(axis=1)
                                      for d in range(1, self.D + 1)], axis=1)
        f = (self.D / np.arange(1, self.D + 1)) ** z
        return np.percentile(self._g[beta] @ f, 95)


def tune(design, groups, attackers, S_att, D, v, h, t_contain) -> Friction:
    """Grid search: the (beta, z) with the highest containment within the normal-user budget.

    groups: list of NormalCost; the p95 cost of every group must stay within BUDGET. delta0 is set
    as large as the budget allows, because more delay never lowers containment (see the note).
    Exact ties go to the smaller z, then the smaller beta.
    """
    best, best_p = None, -1.0
    betas, zs = DESIGNS[design]
    for z in zs:
        for beta in betas:
            unit = max(g.p95(beta, z) for g in groups)
            fr = with_max_delay(BUDGET / unit, beta, z, D)
            p = race(attackers, S_att, fr, D, v, h).contained(t_contain).mean()
            if p > best_p:
                best, best_p = fr, p
    return best
