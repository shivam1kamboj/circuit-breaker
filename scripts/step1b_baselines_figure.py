"""Step 1b figure: min-cut vs guard-the-jewels vs random decoy placement.

Run: python scripts/step1b_baselines_figure.py
Writes figures/step1b_baselines.png and figures/step1b_baselines_numbers.txt.

Choices made:
- Four graph shapes, 5 seeds each (layered_graph seed = 0..4).
- Step 1 budgets, both attackers.
- Min-cut and guard-the-jewels both use place_on with a random order, so when the
  budget does not divide evenly, which nodes get the extra decoy is random (no
  alphabetical bias). Random placement is place_random, as in Step 1.
- Per graph and cell: R placements x N runs. The Monte Carlo standard error (SE)
  of a graph's catch rate is sd(placement means) / sqrt(R). A shape's number is
  the mean over its seeds; its SE is sqrt(sum SE_g^2) / n_seeds. This SE is
  Monte Carlo error only, for these fixed graphs; it does not include the
  spread between graphs (reported separately as the per-seed difference table).
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.world import (
    catch_rate, direct, explorer, jewel_guards, layered_graph, min_cut, place_on,
    place_random,
)

ROOT = Path(__file__).resolve().parents[1]
SHAPES = {
    "default (10,10)": dict(middle=(10, 10)),
    "narrow middle (10,3,10)": dict(middle=(10, 3, 10)),
    "narrow early (3,10,10)": dict(middle=(3, 10, 10)),
    "many jewel roles (10,10), p_jewel=0.3": dict(middle=(10, 10), p_jewel=0.3),
}
SEEDS = range(5)
BUDGETS = [1, 2, 4, 6, 8, 12, 16, 24]
ATTACKERS = {"direct": direct, "explorer": explorer}
PLACEMENTS = ["min-cut", "guard", "random"]
R, N = 100, 400  # placements per cell, runs per placement -> 40,000 runs per graph

rng = np.random.default_rng(0)


def place(name, G, cut, guard, b):
    if name == "min-cut":
        return place_on(cut, b, rng)
    if name == "guard":
        return place_on(guard, b, rng)
    return place_random(G, b, rng)


# p[shape][att, plc] -> array (seeds, budgets); se same shape
p, se, info = {}, {}, {}
for shape, kw in SHAPES.items():
    p[shape], se[shape], info[shape] = {}, {}, []
    graphs = []
    for s in SEEDS:
        G = layered_graph(seed=s, **kw)
        cut, guard = min_cut(G), jewel_guards(G)
        graphs.append((G, cut, guard))
        info[shape].append((s, G.number_of_nodes(), G.number_of_edges(), len(cut),
                            len(guard), cut == guard, cut <= guard))
    for an, att in ATTACKERS.items():
        for plc in PLACEMENTS:
            P = np.zeros((len(SEEDS), len(BUDGETS)))
            E = np.zeros_like(P)
            for i, (G, cut, guard) in enumerate(graphs):
                for j, b in enumerate(BUDGETS):
                    x = [catch_rate(G, place(plc, G, cut, guard, b), att, N, rng)
                         for _ in range(R)]
                    P[i, j], E[i, j] = np.mean(x), np.std(x, ddof=1) / np.sqrt(R)
            p[shape][an, plc], se[shape][an, plc] = P, E


def shape_mean(shape, an, plc):
    P, E = p[shape][an, plc], se[shape][an, plc]
    return P.mean(0), np.sqrt((E ** 2).sum(0)) / len(SEEDS)


# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(2, 2, figsize=(12, 8.5), sharey=True)
colors = {"min-cut": "C3", "guard": "C0", "random": "C7"}
labels = {"min-cut": "min-cut", "guard": "guard the jewels", "random": "random"}
for ax, shape in zip(axes.flat, SHAPES):
    for plc in PLACEMENTS:
        for an, ls, mk in [("direct", "-", "o"), ("explorer", "--", "s")]:
            m, e = shape_mean(shape, an, plc)
            ax.errorbar(BUDGETS, m, yerr=2 * e, ls=ls, marker=mk, ms=4, c=colors[plc],
                        alpha=0.9 if an == "direct" else 0.6, capsize=2,
                        label=f"{labels[plc]}, {an}")
    cs = [r[3] for r in info[shape]]
    gs = [r[4] for r in info[shape]]
    same = sum(r[5] for r in info[shape])
    ax.set(title=f"{shape}\ncut size {min(cs)}-{max(cs)}, guard set {min(gs)}-{max(gs)}, "
                 f"identical in {same}/{len(SEEDS)} seeds",
           xlabel="decoy budget", ylim=(0, 1.02))
    ax.title.set_fontsize(10)
    ax.grid(alpha=0.3)
for ax in axes[:, 0]:
    ax.set_ylabel("P(caught before a crown jewel)")
axes[0, 0].legend(fontsize=7, ncol=2)
fig.suptitle(f"Decoy placement: mean over {len(SEEDS)} graphs per shape, "
             f"error bars = 2 Monte Carlo SE", fontsize=11)
fig.tight_layout()
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/step1b_baselines.png", dpi=150)

# ---------------------------------------------------------------- numbers
L = []
G0 = layered_graph(seed=0)
c0, g0 = min_cut(G0), jewel_guards(G0)
L.append("Default graph layered_graph(seed=0):")
L.append(f"  min-cut         ({len(c0)}): {sorted(c0)}")
L.append(f"  guard-the-jewels ({len(g0)}): {sorted(g0)}")
L.append(f"  same nodes: {c0 == g0}")
L.append("")
L.append(f"Runs: {R} placements x {N} runs = {R * N} runs per graph and cell; "
         f"seeds {list(SEEDS)}.")
L.append("SE = Monte Carlo standard error of the shape mean (fixed graphs).")
L.append("")
for shape in SHAPES:
    L.append(f"=== {shape}")
    L.append("  seed  nodes  edges  cut  guard  identical  cut_subset_of_guard")
    for s, n, e, c, g, same, sub in info[shape]:
        L.append(f"  {s:4d}  {n:5d}  {e:5d}  {c:3d}  {g:5d}  {str(same):9s}  {sub}")
    for an in ATTACKERS:
        L.append(f"  attacker {an}: catch rate (mean over seeds) +- SE")
        L.append("  budget      min-cut          guard         random    cut-guard")
        mc, ec = shape_mean(shape, an, "min-cut")
        mg, eg = shape_mean(shape, an, "guard")
        mr, er = shape_mean(shape, an, "random")
        for j, b in enumerate(BUDGETS):
            d, ed = mc[j] - mg[j], np.hypot(ec[j], eg[j])
            L.append(f"  {b:6d}  {mc[j]:.3f}+-{ec[j]:.3f}  {mg[j]:.3f}+-{eg[j]:.3f}  "
                     f"{mr[j]:.3f}+-{er[j]:.3f}  {d:+.3f}+-{ed:.3f}")
        # per-seed verdict, cut vs guard, at each budget (> 3 SE counts as a difference)
        D = p[shape][an, "min-cut"] - p[shape][an, "guard"]
        ED = np.hypot(se[shape][an, "min-cut"], se[shape][an, "guard"])
        win = (D > 3 * ED).sum(0)
        lose = (D < -3 * ED).sum(0)
        L.append("  per-seed min-cut vs guard (|diff| > 3 SE): "
                 + ", ".join(f"b={b}: {w}W/{l}L" for b, w, l in zip(BUDGETS, win, lose)))
        L.append("  per-seed cut-guard range: "
                 + ", ".join(f"b={b}: [{D[:, j].min():+.2f},{D[:, j].max():+.2f}]"
                             for j, b in enumerate(BUDGETS)))
    L.append("")
(ROOT / "figures/step1b_baselines_numbers.txt").write_text("\n".join(L) + "\n")
print("\n".join(L))
