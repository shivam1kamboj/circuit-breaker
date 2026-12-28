# Experiment C: Degree-weighted min-cut and exact-DP greedy decoy allocation

## Why unweighted min-cut underperformed in Step 1b
In Step 1b (`notes/step1_miss_probability.md`), unweighted `min_cut` tied `place_guard_jewels`
on 5/5 default graphs and lost to `place_guard_jewels` by up to 9 points on 2/5 narrow-early
graphs. The reason: placing $m$ decoys at a node with $k$ real next steps catches with
probability $m / (k + m)$. Minimizing node count $|C|$ can pick high-degree nodes that dilute
each decoy, whereas a jewel neighbour often has $k = 1$.

## Two replacements (`src/cbpoc/decoy_opt.py`)
1. **Degree-weighted min-cut (`place_weighted_cut`):** Node-splitting max-flow where each node's
   capacity is its shortest-path real out-degree $k_v$ (minimizing $\sum_{v \in C} k_v$), then
   allocating decoys greedily across the cut.
2. **Exact-DP greedy allocation (`place_greedy_dp`):** For a `direct` attacker, the exact miss
   probability from every node $u$ obeys the bottom-up recurrence:
   $$M(u) = \frac{1}{k_u + m_u} \sum_{v \in N_{\text{dir}}(u)} M(v), \qquad M(\text{jewel}) = 1$$
   Each decoy $1, \dots, B$ is placed on the node giving the largest exact drop in mean $M(s)$
   across entry nodes. Because $1/(k_u + m_u)$ has strictly diminishing marginal returns, this
   directly exploits both choke points *and* low-degree nodes (and stacks decoys across multiple
   layers at larger budgets).

## Key measured results (`figures/expC_numbers.txt`, `figures/expC_minimax_decoys.png`)
Mean catch rate over 5 seeds per shape (exact DP for `direct`, 2,000 Monte Carlo runs/cell for `explorer`):

| Shape | Budget | `min-cut` | `guard` | `weighted-cut` | `greedy-dp` | Gain vs. best baseline |
|---|---|---|---|---|---|---|
| default (10,10) | 4 / 24 | 0.350 / 0.710 | 0.347 / 0.711 | 0.398 / 0.722 | **0.404 / 0.759** | **+5.4 / +4.8 pts** |
| narrow middle (10,3,10) | 4 / 24 | 0.423 / 0.815 | 0.366 / 0.812 | 0.472 / 0.840 | **0.505 / 0.923** | **+8.1 / +10.8 pts** |
| narrow early (3,10,10) | 4 / 24 | 0.370 / 0.703 | 0.343 / 0.706 | 0.425 / 0.740 | **0.455 / 0.810** | **+8.5 / +10.4 pts** |
| many jewel roles (p=0.3) | 4 / 24 | 0.195 / 0.638 | 0.188 / 0.628 | 0.302 / 0.678 | **0.305 / 0.725** | **+10.9 / +8.7 pts** |

- **Zero per-seed regressions:** Across all 4 shapes × 5 seeds × 8 budgets (160 cells),
  `greedy-dp` never loses to `guard` or `min-cut` on any seed (`min diff >= 0.0000`).
- **Explorer attacker bonus:** Even though `greedy-dp` optimizes for `direct`, it also beats
  `min-cut`, `guard`, and `random` on `explorer` across all 4 shapes (including narrow-early
  budget 24: `greedy-dp` **0.807** vs. `random` 0.771 and `min-cut` 0.703).
