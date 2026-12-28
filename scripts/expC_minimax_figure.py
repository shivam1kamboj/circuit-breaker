"""Experiment C figure: degree-weighted cut and exact-DP greedy allocation vs Step 1b baselines.

Run: python scripts/expC_minimax_figure.py
Writes figures/expC_minimax_decoys.png and figures/expC_numbers.txt.
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.decoy_opt import exact_direct_catch_rate, place_greedy_dp, place_weighted_cut
from cbpoc.world import (
    catch_rate,
    direct,
    explorer,
    jewel_guards,
    layered_graph,
    min_cut,
    place_on,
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
METHODS = ["min-cut", "guard", "weighted-cut", "greedy-dp", "random"]

rng = np.random.default_rng(0)

# Exact catch rate for direct attacker (0 Monte Carlo noise for deterministic placers;
# mean over 30 random placements for min-cut/guard tie-break and random)
dir_rates = {sh: {m: np.zeros((len(SEEDS), len(BUDGETS))) for m in METHODS} for sh in SHAPES}
exp_rates = {sh: {m: np.zeros((len(SEEDS), len(BUDGETS))) for m in METHODS} for sh in SHAPES}

N_EXP_RUNS = 2000

for sh, kw in SHAPES.items():
    for i, s in enumerate(SEEDS):
        G = layered_graph(seed=s, **kw)
        cut, guard = min_cut(G), jewel_guards(G)
        for j, b in enumerate(BUDGETS):
            # Deterministic new placers
            d_wcut = place_weighted_cut(G, b)
            d_gdp = place_greedy_dp(G, b)

            # Direct attacker (exact DP, averaged over 20 tie-break draws for min-cut/guard/random)
            dir_rates[sh]["weighted-cut"][i, j] = exact_direct_catch_rate(G, d_wcut)
            dir_rates[sh]["greedy-dp"][i, j] = exact_direct_catch_rate(G, d_gdp)
            dir_rates[sh]["min-cut"][i, j] = np.mean([exact_direct_catch_rate(G, place_on(cut, b, rng)) for _ in range(20)])
            dir_rates[sh]["guard"][i, j] = np.mean([exact_direct_catch_rate(G, place_on(guard, b, rng)) for _ in range(20)])
            dir_rates[sh]["random"][i, j] = np.mean([exact_direct_catch_rate(G, place_random(G, b, rng)) for _ in range(20)])

            # Explorer attacker (Monte Carlo)
            exp_rates[sh]["weighted-cut"][i, j] = catch_rate(G, d_wcut, explorer, N_EXP_RUNS, rng)
            exp_rates[sh]["greedy-dp"][i, j] = catch_rate(G, d_gdp, explorer, N_EXP_RUNS, rng)
            exp_rates[sh]["min-cut"][i, j] = catch_rate(G, place_on(cut, b, rng), explorer, N_EXP_RUNS, rng)
            exp_rates[sh]["guard"][i, j] = catch_rate(G, place_on(guard, b, rng), explorer, N_EXP_RUNS, rng)
            exp_rates[sh]["random"][i, j] = catch_rate(G, place_random(G, b, rng), explorer, N_EXP_RUNS, rng)

# ---------------------------------------------------------------- figure
fig, axes = plt.subplots(2, 2, figsize=(12.5, 8.5), sharey=True)
colors = {"min-cut": "C3", "guard": "C0", "weighted-cut": "C1", "greedy-dp": "C2", "random": "C7"}
styles = {"min-cut": "--", "guard": ":", "weighted-cut": "-.", "greedy-dp": "-", "random": ":"}

for ax, sh in zip(axes.flat, SHAPES):
    for m in METHODS:
        ax.plot(BUDGETS, dir_rates[sh][m].mean(0), styles[m], marker="o", ms=4, lw=1.8,
                color=colors[m], label=f"{m} (direct)")
    ax.set(title=sh, xlabel="Decoy budget", ylim=(0, 1.02))
    ax.grid(alpha=0.3)
for ax in axes[:, 0]:
    ax.set_ylabel("Exact P(caught before crown jewel)")
axes[0, 0].legend(fontsize=8, loc="lower right")
fig.suptitle("Experiment C: Degree-Weighted Cut & Exact-DP Greedy vs. Step 1b Baselines (Direct Attacker, 5 seeds)", fontsize=11)
fig.tight_layout()
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/expC_minimax_decoys.png", dpi=150)

# ---------------------------------------------------------------- numbers
L = [
    "Experiment C: Degree-weighted min-cut & exact-DP greedy decoy allocation",
    "Direct attacker: exact analytical DP catch rate (mean over 5 seeds).",
    "Explorer attacker: Monte Carlo (2,000 runs/graph/cell, mean over 5 seeds).",
    "",
]
for sh in SHAPES:
    L.append(f"=== {sh}")
    L.append("  [direct attacker]   budget   min-cut   guard    w-cut   greedy-dp  gdp-max(mc,g)")
    for j, b in enumerate(BUDGETS):
        mc = dir_rates[sh]["min-cut"][:, j].mean()
        gd = dir_rates[sh]["guard"][:, j].mean()
        wc = dir_rates[sh]["weighted-cut"][:, j].mean()
        gp = dir_rates[sh]["greedy-dp"][:, j].mean()
        gap = gp - max(mc, gd)
        L.append(f"                      {b:6d}   {mc:.4f}   {gd:.4f}   {wc:.4f}    {gp:.4f}     {gap:+.4f}")
    # Check per-seed worst-case loss of greedy-dp vs guard and min-cut
    diff_g = dir_rates[sh]["greedy-dp"] - dir_rates[sh]["guard"]
    diff_mc = dir_rates[sh]["greedy-dp"] - dir_rates[sh]["min-cut"]
    L.append(f"  per-seed greedy-dp vs guard   range: [{diff_g.min():+.4f}, {diff_g.max():+.4f}]")
    L.append(f"  per-seed greedy-dp vs min-cut range: [{diff_mc.min():+.4f}, {diff_mc.max():+.4f}]")
    L.append("  [explorer attacker] budget   min-cut   guard    w-cut   greedy-dp   random")
    for j, b in enumerate(BUDGETS):
        mc = exp_rates[sh]["min-cut"][:, j].mean()
        gd = exp_rates[sh]["guard"][:, j].mean()
        wc = exp_rates[sh]["weighted-cut"][:, j].mean()
        gp = exp_rates[sh]["greedy-dp"][:, j].mean()
        rd = exp_rates[sh]["random"][:, j].mean()
        L.append(f"                      {b:6d}   {mc:.4f}   {gd:.4f}   {wc:.4f}    {gp:.4f}     {rd:.4f}")
    L.append("")
(ROOT / "figures/expC_numbers.txt").write_text("\n".join(L) + "\n")
print("\n".join(L))
