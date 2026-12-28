# Experiment H: depth-graded friction ("critical slowing down")

Every API call waits δ = δ0 · min(g_max, e^(β·max(0,S))) · (D/d)^z. S is the evidence score, d the hops
left to a crown jewel, D the depth of the entries (3 here). z = 0 ignores depth, β = 0 ignores the score.
Code `src/cbpoc/friction.py`, tests `tests/test_friction.py`, all numbers `figures/expH_numbers.txt`
(`scripts/expH_figure.py`, under 1 minute). Tags: **proven**, **model** (simulated), **measured** (AWS clocks only).

## Verdict: Partial. Friction works. Depth is not what makes it work.
**Corrections after the independent review** (`figures/expH_checks_numbers.txt`) [model]:
- Everything below assumes the score is known instantly. With the score 5 s late, containment at v = 10 is 0 on every clock.
- With an instant score, refusing calls at h contains at least as many attackers as any friction: both need the score to cross h in time.
- The β ≤ 0.95 limit, not depth, makes the gain in the table. With β up to 3, flat friction reaches the same containment.

Main case: 10 calls per node, then a move (33 calls to the jewel), v = 10 calls/s, h = ln 1000, H2 score,
10,000 attackers, direct attacker, graph seed 0 [model]. "Gain" is depth × score minus flat score.

| service (time to contain, measured) | no friction | flat score | depth × score | gain, all users' p95 < 1 s | admin p95 paid for it | gain, admins' p95 < 1 s too | verdict |
|---|---|---|---|---|---|---|---|
| Secrets Manager 22.3 s | 0 | 0.999 | 0.999 | +0.0005 ± 0.0002 | 1.9 s | 0.0000 | Partial |
| S3 45.2 s | 0 | 0.998 | 0.999 | +0.0010 ± 0.0003 | 7.5 s | −0.0001 ± 0.0001 | Partial |
| DynamoDB 313.9 s | 0 | 0.987 | 0.996 | +0.0087 ± 0.0009 | 234 s | −0.0002 ± 0.0001 | Partial |
| SSM 443.8 s | 0 | 0.979 | 0.994 | +0.0143 ± 0.0012 | 947 s | 0.0000 | Partial |

- The first half of the claim (at least 90% contained, normal p95 < 1 s) holds on all four clocks, for both attackers.
  The explorer is easier to contain (0.997 or more with depth × score) and gets the same verdict.
- The second half (beats flat friction) holds only with β ≤ 0.95 (see the corrections above). Even then, the p95 over all users cannot see the 2% of
  admins who work one hop from a jewel, and they pay for the whole gain. Hold them to 1 s as well: gain 0.
- Same picture on 5 seeds and on the narrow shape (10, 3, 10), each retuned: the direct-attacker gain on SSM is
  +0.0128 (SD 0.0013) and +0.0014 (SD 0.0004), and 0.0000 ± 0.0002 once admins are protected.
- **The 90% needs a noisy attacker.** With flat score friction, S3 falls to 0.93 at 5 calls per node, 0.71 at 3, 0.49 at 2.
  SSM: 0.86 at 7, 0.48 at 5, 0.05 at 3. Here the score, not the budget, binds: it crosses h too late or never
  (it crosses in time for 0.83 of attackers at 3 calls per node, and no friction can beat that).

**When depth does pay, with β ≤ 0.95 only** [model]. With β up to 3, flat friction also reaches 0.82 in this case. If admins make 20 calls near the jewel per session instead of 400 (just-in-time access),
the last ring can be slower within the same 1 s. At 3 calls per node on S3: 0.82 against 0.71 for flat.
With β ≤ 0.95, depth weighting is worth as much as the gap between normal traffic far from and near the jewels.

## (a) Tail bound for normal users [proven]
**Assumptions.** Given the past, each normal call has type distribution P0, the same P0 that is in the score; P1 is fixed.
Any session length.
**Proof.** M_n = e^(S_n) is non-negative and E[M_n | past] = M_(n−1) · Σ P0·(P1/P0) = M_(n−1), with M_0 = 1. Let τ be
the first n with M_n ≥ a. Stopping keeps the mean: 1 = E[M_min(τ,n)] ≥ a·P(τ ≤ n). Let n → ∞: P(sup M ≥ a) ≤ 1/a (Ville).
With a = e^s: P(sup S ≥ s) ≤ e^−s. Since g ≥ x > 1 means S ≥ ln(x)/β, **P(sup g ≥ x) ≤ x^(−1/β)**. ∎

**Consequences.** E[sup g] ≤ 1 + ∫₁^∞ x^(−1/β) dx = 1/(1−β), finite for β < 1. The variance is finite for β < 1/2.
These are also necessary for an endless, uncapped session: the tail of sup S is then C·e^−s up to a bounded factor
(Cramér-Lundberg, a known result, not proven here). A cap or a finite session makes every moment finite, but heavy.

**What suspicion costs a normal user** [proven]. E[Σ_n e^(βS_n)] = m/(1−m), with m = Σ P0^(1−β) P1^β < 1 for 0 < β < 1.
This is 4.5 calls' worth at β = 0.5 and 23 at β = 0.95, next to 400 calls at g = 1. (At β = 0.95 the simulation gives 10.0 ± 1.1:
rare large values dominate the mean, so that error bar is not reliable.) It diverges at β = 1: that is the critical
point for normal users. Below it the score factor is almost free, which is why flat score friction is already so good.

**The walk home.** A normal user's walk is all `assume_role` calls, which breaks "calls come from P0". In H1 each adds ln 4, so
the bound becomes E[min(1, 4^moves · e^−s)]; H1 contains 1.5% of normal sessions by mistake at h = ln 1000 [model].
H2 scores a move by where it goes. For every normal move Σ q_normal · (q_attacker/q_normal) ≤ 1, so e^S is a supermartingale
and e^−s holds again (0.035% by mistake [model]). This needs the user's home to be known and the walk model to be right.

## (b) Time to the jewel, direct attacker
c calls per node, then one move. KL = 0.898 nats per call, ln 4 per move. Let a = e^(β·KL) and A = a^c · 4^β (growth per ring):

**T ≈ D(c+1)/v + δ0 · [a + … + a^c + A] · Σ_{d=D..1} (D/d)^z · A^(D−d)**

- Exact for β = 0. For β > 0 an **approximation** of the median: it puts the mean score in the exponent and ignores g_max and the
  floor at S = 0. It is within 4% of the simulated median for β ≤ 0.5 with H1
  (`figures/expH_slowing.png`), and up to 22% off with H2.
- The mean is a different number. Replace a by E[e^(β·LLR)]; rare decoy touches then dominate it, and simulation of it
  converges badly. With the cap, `direct_time_exact` follows the full distribution of S and agrees with simulation (largest
  deviation 2.6 standard errors; the settings share one sample. Six fresh samples stay within 2.4, `figures/expH_checks_numbers.txt`).
- **The last ring.** With β = 0 it takes the share 1/Σ_{d≤D} d^−z: 0.55 at z = 1 and 0.73 at z = 2 for D = 3. For very
  deep graphs the share stays above 0 only for z > 1, and passes one half at z = 1.73. With β > 0 each ring is A times slower
  than the one before (A = 13 at β = 0.25, c = 10), even at z = 0. The score already does what depth was meant to do.

## (c) Why depth cannot win at equal cost for everyone [proven under the stated condition]
1. Once the score has crossed h, the attacker wins only if its remaining calls take less than the time to contain. More delay
   on any call never helps it. So containment never falls when any delay grows.
2. Suppose users at every depth d make equally many calls there with the same score statistics, so at a given β their p95
   cost is δ0·(D/d)^z·Q with one common Q. Each group's budget B gives δ0·(D/d)^z ≤ B/Q at every depth.
3. Flat friction with δ0 = B/Q meets every budget with equality, so its delay is at least as large at every node. By step 1
   no depth profile beats it. ∎

In the model the condition holds up to small differences in the walk home. If a group makes N_d calls at its depth, the same argument
gives the best profile as δ ∝ 1/N_d: slow the places where normal users rarely call.

## Modelling choices
- **Clocks** are read from the figure files. They agree with the task list (SSM is 443.8 s, listed as 444).
- **Depth** of a node with no way to a jewel is D (outer ring). d = ∞ would make it free for any z > 0.
- **Moves.** Every move, forwards or back, is one `assume_role` call made at the node being left, for users and attackers alike.
- **Homes.** One per entry, drawn from reachable roles at depth ≥ 2. Admin sessions (2%) start at an entry that reaches a depth-1 role.
- **Attacker.** c = 10 is not given in the task; the sweep is in section 7 of the numbers file. Its calls come from P1, which includes
  5% decoy touches; without them SSM drops to 0.94. It starts at entries that can reach a jewel. H2 scores it against the stolen user's home.
- **H2 replaces** the call-type term on graph moves instead of adding to it (reason in (a)). Moves a normal user never makes add about 3 nats.
  The supermartingale property is exact on layered graphs, where a wrong step cannot lead home.
- **Crossing time** is when the crossing call has been served. This is the conservative choice.
- **g_max** is set so that no single delay can pass 60 s (a usual client read timeout). A longer wait is a denial, not friction.
- **β ≤ 0.95**, from (a). The optimum sits at that edge, and flat is tuned on the same grid. z up to 14, so the edge of the z grid does not decide.
- **Tuning** per design and service, on the direct attacker at v = 10. δ0 is the largest that keeps p95 ≤ 0.95 s. Evaluation on fresh samples
  gives p95 = 0.95 s.
- **Two budgets.** "all" is the task's. "all+admin" was added because "all" lets depth-only friction (z = 14) pass S3 while an admin waits over four hours.

Normal-user cost with flat score friction: p95 0.95 s, p99 1.03 s, largest single delay in 20,000 sessions 9.5 s, 0.06% of sessions
with a delay over 1 s. A 4,000-call session pays 9.3 s at p95, because the baseline grows with the number of calls.

**Limits.** P0 and P1 are assumed, not measured on real traffic. Calls are sequential: an attacker that sends its calls in parallel, or opens new
sessions, pays less. The proxy that applies the delay does not exist. A later red-team pass found that a quiet attacker, one who pads with harmless reads, and an insider all beat this design, so it was dropped.

## Prior art (about 30 minutes of web search; no systematic patent search)
Depth-and-score-weighted delay of API calls, tuned against a measured time to contain, is new **as far as we found**. Each part exists:
- *Delay that grows exponentially with suspicion:* pH, [Somayaji and Forrest, USENIX Security 2000](https://www.usenix.org/events/sec2000/full_papers/somayaji/somayaji.pdf),
  delays each system call by 2^(recent anomalies). This is our score factor, 26 years earlier.
- *Delay by risk score:* [US 10469322](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10469322) and
  [US 12282466](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/12282466) delay responses above a threshold (read as search summaries only).
- *Control by risk and sensitivity:* [Fuzzy MLS, IBM](https://patents.google.com/patent/US8087090) and
  [risk-based authentication](https://www.ibm.com/think/topics/risk-based-authentication) step up checks for sensitive resources. No delay by graph distance.
- *Tarpits:* [survey of cyber deception](https://arxiv.org/pdf/2007.14497) (LaBrea and successors). Delay for everyone who connects, not by depth.
- *Time before the jewel as the target:* [Ngo, Guo and Nguyen 2024](https://arxiv.org/abs/2403.18162) place decoys in Active Directory to maximise the
  time between first alarm and domain admin. Same objective, decoys instead of delay.
- *Moving target defence:* [attack-graph based](https://typeset.io/pdf/attack-graph-based-moving-target-defense-in-software-defined-wa0qi29xvn.pdf) work ranks paths to critical assets and changes the network (search summary only).
