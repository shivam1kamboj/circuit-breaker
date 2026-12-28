# Step 1: miss probability with decoys

A **decoy** is a fake next step that looks real. Touching one means the attacker is caught.
At a node with k real next steps and m decoys, the attacker cannot tell them apart.

## (a) j hops, one pick at each of j cut nodes
Each pick misses the decoys with probability k/(k+m), and the picks are independent:

P(miss) = (k/(k+m))^j

## (b) j picks at one node, no repeats
The attacker takes j distinct items out of k+m. A miss means all j are real:

P(miss) = C(k,j) / C(k+m,j) = ∏_{i=0}^{j-1} (k-i)/(k+m-i)

Each factor (k-i)/(k+m-i) is ≤ k/(k+m), so (b) ≤ (a), with equality only at j = 1.
Reason: every real item taken leaves the decoys a larger share of what is left.

## Where to put decoys
A **min-cut** is the smallest set of nodes that every entry → crown-jewel path crosses.
Decoys there are met by every attack. Random decoys mostly sit off the attack paths.

Result on the default graph (45 nodes, cut size 4), direct attacker:
min-cut catches 47% at a budget of 4 decoys vs 10% for random, and 80% vs 53% at 24.
Min-cut wins at every budget (see `figures/step1_numbers.txt`).

Caveat: with a budget smaller than the cut size, part of the cut is bare, and
the result depends on which cut nodes get decoys (more traffic → better).

## Step 1b: min-cut vs "guard the jewels" (fairer baseline)
Random placement is a weak comparison. The obvious rule to use is **guard the jewels**:
spread the decoys evenly over the nodes with a direct edge to a crown jewel
(`place_guard_jewels` in `src/cbpoc/world.py`).

**Default graph:** the min-cut and the guard set are the *same 4 nodes* (L2_0, L2_6, L2_7, L2_8).
So the Step 1 result "min-cut beats random" is really "guarding the jewels beats random".
On the default shape, min-cut adds nothing: it coincided with the guard set in 5 of 5 seeds.

**Other shapes** (5 seeds each, 40,000 runs per graph and point, mean over seeds ± Monte Carlo
standard error; full table in `figures/step1b_baselines_numbers.txt`, figure
`figures/step1b_baselines.png`). Gap = min-cut minus guard, direct attacker:

| shape | sets equal | gap at budget 2 | gap at 4 | gap at 8 | gap at 24 |
|---|---|---|---|---|---|
| default (10,10) | 5/5 | 0.00 ± 0.004 | 0.00 ± 0.003 | 0.00 ± 0.002 | 0.00 ± 0.001 |
| narrow middle (10,3,10) | 0/5 | +0.06 ± 0.005 | +0.04 ± 0.004 | +0.02 ± 0.002 | +0.003 ± 0.001 |
| narrow early (3,10,10) | 0/5 | +0.05 ± 0.003 | +0.02 ± 0.002 | +0.00 ± 0.002 | −0.005 ± 0.001 |
| many jewel roles (p_jewel=0.3) | 2/5 | +0.01 ± 0.003 | +0.02 ± 0.003 | +0.02 ± 0.002 | +0.01 ± 0.002 |

The explorer attacker gives nearly the same numbers. Plainly:
- Min-cut helps only when the choke point is *not* next to the jewels. Then it is smaller than
  the guard set, so each decoy covers more traffic. The gain is largest at small budgets
  (about +5 points of catch rate at a budget of 2) and fades to about 0 by a budget of 24.
- When few roles reach the jewels (the default), the guard set *is* the min-cut. No advantage.
- The min-cut is not always better graph by graph. In the narrow-early shape, 2 of 5 graphs
  have guard-the-jewels ahead by up to 9 points at budgets ≥ 4. Reason: a cut node with many
  real next steps k dilutes its decoys (catch m/(k+m)), while a jewel neighbour often has
  k = 1. Fewest nodes is not the same as most catches.
- Both beat random for the direct attacker everywhere. For the explorer, which backtracks
  and visits many nodes, random placement can win at large budgets (narrow early, budget 24:
  random 0.78 vs min-cut 0.70), because spread-out decoys are met many times.

**Assumption:** the attacker cannot tell a decoy from a real next step; every result here
assumes this.
