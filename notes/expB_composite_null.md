# Experiment B: Composite-null e-process and novelty-filtered padding defense

## Two security gaps in the default score
1. **Off-model benign tools:** Under fixed `P0`, a harmless tool (`[0.10, 0, 0.60, 0, 0.30, 0]`)
   is contained **100%** of the time (~9 calls); a read-only auditor (`[0.45, 0, 0.50, 0.05, 0, 0]`)
   is contained **31.3%** of the time.
2. **Padding attack:** Adding `r` harmless reads after each attack call drops plain LLR detection
   from 100% to **12.0%** at `r = 1` and **0.2%** at `r = 4`.

## Upgrade 1: Composite-null trajectory-minimum e-process
Given a family of benign role profiles $\mathcal{P}_0 = \{P_0^{(1)}, \dots, P_0^{(K)}\}$, define:
$$S_n^{\text{comp}} = \min_{P \in \mathcal{P}_0} \sum_{i=1}^n \log \frac{P_1(X_i)}{P(X_i)}$$
For every true benign profile $P^* \in \mathcal{P}_0$,
$$\exp(S_n^{\text{comp}}) = \min_{P \in \mathcal{P}_0} \prod_{i=1}^n \frac{P_1(X_i)}{P(X_i)} \le \prod_{i=1}^n \frac{P_1(X_i)}{P^*(X_i)}.$$
Because the right-hand side is a mean-1 martingale under $P^*$, Ville's inequality gives:
$$\sup_{P^* \in \mathcal{P}_0} \mathbb{P}_{P^*}\!\left(\exists n:\; S_n^{\text{comp}} \ge h\right) \le e^{-h}$$
for any session length, with **no union-bound penalty** ($\ln K$ is not paid). Combining this with
the decoy/type channel split (`composite_decoy_split_crossing`, threshold $h + \ln 2$ each) keeps
the exact $e^{-h}$ cap across all profiles in $\mathcal{P}_0$.

By contrast, taking the worst-case profile *pointwise* at each call
($\sum_i \log(P_1(X_i) / \max_P P(X_i))$) loses almost all power (33.8% detection even at $r = 0$)
because it allows an attacker to stitch together incompatible roles.

## Upgrade 2: Novelty-filtered stream (padding defense)
In real API telemetry, padding with repeated harmless reads on the same resource adds zero new
state transitions. Filtering out duplicate `(action, resource)` calls before updating the
e-process prevents repeated reads from eroding the score.

## Key measured results (`figures/expB_numbers.txt`, `figures/expB_composite_eprocess.png`)
At $h = \ln 1000$ (Ville cap $e^{-h} = 0.00100$):
- **Benign false containment (20,000 sessions × 400 calls across 5 profiles):**
  - Plain LLR: `default_P0` 0.025%, `harmless_tool` **100.0%**, `readonly_auditor` **31.3%**.
  - Composite decoy-split: **≤ 0.025% on all 5 profiles** (`0.00025`, `0.00000`, `0.00000`, `0.00010`, `0.00005`).
- **Padded attacker detection (10,000 sessions/cell, before 50th attack call):**
  - Plain (default): `r=0`: 100.0%, `r=1`: 12.0%, `r=4`: 0.2%.
  - Composite decoy-split (no novelty filter): `r=0`: 100.0%, `r=1`: 70.3%, `r=4`: 44.0% (matches fixed-`P0` decoy-separate with zero power loss).
  - Composite decoy-split + novelty filter (1 pad target): `r=1`: **99.99%**, `r=4`: **99.99%** (5 pad targets: **99.82%** at `r=4`).
  - No-decoy attacker + `r=1` padding (1 pad target): **99.93%** (vs. 0% for plain, floored, and split).

**Honest limit:** If an attacker pads by reading *many distinct, previously unseen* benign
resources, the novelty filter passes them through and detection falls back to the decoy channel
(70% at `r=1`, 44% at `r=4`). Novelty filtering raises the attacker's cost from cheap single-target
looping to broad benign enumeration.
