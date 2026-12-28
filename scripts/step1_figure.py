"""Step 1 figure: Monte Carlo vs formula, and min-cut vs random decoys.

Run: python scripts/step1_figure.py
Writes figures/step1_toy_world.png and figures/step1_numbers.txt.
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.world import (
    catch_rate, direct, enumerate_at_node, explorer, ladder_graph, layered_graph,
    min_cut, p_miss_hops, p_miss_picks, place_on, place_random,
)

ROOT = Path(__file__).resolve().parents[1]
rng = np.random.default_rng(0)
K, M, N = 4, 1, 10_000
js = np.arange(1, 6)
lines = []

# Left panel: miss probability vs number of choices j.
mc_a = [1 - catch_rate(*(lambda G, c: (G, {x: M for x in c}))(*ladder_graph(j, K)),
                       explorer, N, rng, ["c0"]) for j in js]
jb = js[js <= K]  # j > k forces a decoy pick, P(miss) = 0
mc_b = [np.mean([enumerate_at_node(K, M, j, rng) for _ in range(N)]) for j in jb]

# Right panel: catch rate vs decoy budget on the layered graph.
G = layered_graph(seed=0)
cut = min_cut(G)
budgets = [1, 2, 4, 6, 8, 12, 16, 24]
res = {}
for name, att in [("explorer", explorer), ("direct", direct)]:
    res[name, "cut"] = [catch_rate(G, place_on(cut, b), att, 4000, rng) for b in budgets]
    res[name, "rand"] = [np.mean([catch_rate(G, place_random(G, b, rng), att, 200, rng)
                                  for _ in range(20)]) for b in budgets]

fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.2))
a.semilogy(js, [p_miss_hops(K, M, j) for j in js], "-", c="C0",
           label="(a) hops: $(k/(k+m))^j$")
a.semilogy(js, mc_a, "o", c="C0", label="(a) simulated explorer")
a.semilogy(jb, [p_miss_picks(K, M, j) for j in jb], "-", c="C1",
           label="(b) picks at one node: $C(k,j)/C(k+m,j)$")
a.semilogy(jb, mc_b, "s", c="C1", label="(b) simulated")
a.set_xticks(js)
a.set(xlabel="choices the attacker makes, j", ylabel="P(miss) = P(no decoy touched)",
      title=f"Simulation matches formula (k={K} real, m={M} decoy)")
a.legend(fontsize=8)

for name, c in [("direct", "C3"), ("explorer", "C2")]:
    b.plot(budgets, res[name, "cut"], "-o", c=c, label=f"{name}, decoys at min-cut")
    b.plot(budgets, res[name, "rand"], "--s", c=c, alpha=0.7, label=f"{name}, random placement")
b.set(xlabel="decoy budget", ylabel="P(caught before a crown jewel)", ylim=(0, 1.02),
      title=f"Min-cut beats random ({G.number_of_nodes()} nodes, cut size {len(cut)})")
b.legend(fontsize=8)
fig.tight_layout()
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/step1_toy_world.png", dpi=150)

lines.append(f"graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges, "
             f"min-cut size {len(cut)}")
lines.append("budget  direct_cut  direct_rand  explorer_cut  explorer_rand")
for i, bud in enumerate(budgets):
    lines.append(f"{bud:6d}  {res['direct','cut'][i]:10.3f}  {res['direct','rand'][i]:11.3f}"
                 f"  {res['explorer','cut'][i]:12.3f}  {res['explorer','rand'][i]:13.3f}")
(ROOT / "figures/step1_numbers.txt").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
