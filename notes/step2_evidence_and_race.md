# Step 2: evidence score and the race

## Evidence score
Each API call has a type x. Benign sessions draw x from p0, attackers from p1.
Score after n calls: S_n = Σ log p1(x_i)/p0(x_i) (log-likelihood ratio, in nats).
Contain the session when S_n ≥ h.

**False-containment bound.** Under benign traffic, E[p1(x)/p0(x)] = Σ p1 = 1,
so exp(S_n) is a non-negative martingale with mean 1. Ville's inequality:
P(sup_n exp(S_n) ≥ e^h) ≤ e^-h. So P(benign session ever contained) ≤ e^-h, for any session length.

**Detection time.** Under attack, S_n drifts up by D(p1‖p0) per call (Kullback-Leibler divergence).
Wald: mean calls to detect ≈ h / D(p1‖p0), plus a small overshoot.
With the default p0, p1: D = 0.90 nats per call; at h = ln 1000 = 6.9, mean 9.2 calls, p95 19.
A decoy touch alone adds log(0.05/0.0001) = 6.2, so Step 1 decoys feed straight into this score.

## The race
Attacker: v calls/second, objective after n_obj calls. Containment lands D seconds after detection.
Contained in time iff τ/v + D < n_obj/v, i.e. **τ + v·D < n_obj**.

So the phase diagram depends on speed and delay only through v·D, the calls the attacker
makes during the delay. Boundary lines are v·D = const (straight lines on log-log axes).
For 90% containment with n_obj = 50: v·D < 50 − τ_90 ≈ 34 calls.

| attacker speed | max total delay for 90% containment |
|---|---|
| 0.1 calls/s (careful human) | 340 s |
| 1 call/s (scripted) | 34 s |
| 10 calls/s (automated agent) | 3.4 s |

Step 3 measures the real D on AWS and places it on this diagram.

## Padding attack and two fixes (Change 3, 2026-11-21)
**Attack.** The score is a plain sum, and a "read" adds log(0.15/0.55) = −1.30. The attacker draws
calls from p1 and adds r reads after each one. We measure P(S reaches h = ln 1000 before the 50th
attack call), checking after every call, padding included ("before" = within the first 49·(r+1)
calls, the same strict τ < n_obj as the race). Per attack-plus-padding block the mean evidence is
0.90 − 1.30·r, negative from r = 1. Code: `padded_attacker_calls`, `p_detect_padded` in
`src/cbpoc/evidence.py`; numbers: `figures/step2b_padding_numbers.txt`; figure: `figures/step2b_padding.png`.

**Fixes tried** (the default score is still the plain sum):
- *Floored* (CUSUM, cumulative-sum change detector): W_n = max(0, W_{n−1} + evidence). Contain at W ≥ h.
- *Decoy-separate* (choice made here): split each call into two observations, "decoy or not" and
  "type, given not a decoy". The call's evidence is exactly the sum of the two channel evidences.
  Keep two plain sums: the decoy channel (+6.21 per decoy touch, −0.051 per other call) and the type
  channel. Contain when either reaches h + ln 2. Harmless calls now cost the decoy evidence 0.051
  each instead of 1.30, so they erode it about 25 times more slowly, but they still erode it.
  Chosen over "contain on any decoy touch", which under this p0 (decoy 0.0001 per call) contains
  3.9% of benign 400-call sessions and 33% of 4,000-call ones.

**Results** (h = ln 1000; detection: 20,000 attacker sessions per cell, SE ≤ 0.004;
false containment: 200,000 benign sessions, SE in brackets):

| variant | r=0 | r=1 | r=2 | r=3 | r=4 | false cont., 400 calls | 4,000 calls |
|---|---|---|---|---|---|---|---|
| plain | 1.00 | 0.12 | 0.008 | 0.003 | 0.002 | 0.00043 (0.00005) | 0.00044 (0.00005) |
| floored | 1.00 | 0.45 | 0.19 | 0.11 | 0.11 | 0.074 (0.0006) | 0.54 (0.001) |
| decoy-separate | 1.00 | 0.70 | 0.57 | 0.51 | 0.44 | 0.00034 (0.00004) | 0.00030 (0.00004) |

If the attacker also never touches a decoy, all three are at 0 for every r ≥ 1.

**Proven versus measured.** All proofs assume benign calls follow p0 given the past.
- *Plain.* Proven: P(benign session ever contained) ≤ e^−h for any length (Ville, above).
  Proven: for r = 1 and an attacker who never touches a decoy, detection is exactly 0, because the
  best call is get_secret (+1.388) and every call is followed by a read (−1.299), so any stretch of the
  first 98 calls sums to at most 49·1.388 − 48·1.299 = 5.7 < 6.9. For r ≥ 2 the margin is larger. Measured only: detection against r with decoys (12% at r = 1).
- *Floored.* No session-length-free bound: exp(W_n) is not a supermartingale, so Ville does not apply.
  Proven here (loose): W_m ≥ h for some m ≤ n means S_m − S_k ≥ h for some start k < m; each restarted
  sum obeys Ville, so a union bound over the n starts gives P(contained within n calls) ≤ n·e^−h
  (0.4 at 400 calls, vacuous at 4,000). Known result, not proven here: for i.i.d. p0 calls, the CUSUM
  mean run length to a false alarm is at least e^h calls (Lorden 1971, from the same restart
  argument). So false containment grows with session length; measured 7.4% at 400 calls and 54% at
  4,000. The same "exactly 0" argument holds (it bounds every stretch, which is all the floor can use). Measured only:
  the detection gain (45% at r = 1).
- *Decoy-separate.* Proven: each channel is a likelihood ratio, so exp(channel) is a mean-1
  martingale under p0 (checked in `test_fix_split`). Ville on each at h + ln 2 plus a union bound gives
  P(benign ever contained) ≤ 2·e^−(h+ln 2) = e^−h for any length, the same cap as plain. Measured only:
  the detection gain (70% at r = 1, 44% at r = 4). There is no proof that padding cannot win; the
  decoy channel still drifts down by 0.051 per harmless call, and one decoy touch (likelihood ratio
  500) is below the 2,000 needed, so detection needs about two decoy touches.

**Limit.** A score built only from call types and capped by a false-alarm bound under p0 must give
common benign calls negative evidence on average (E_p0[e^evidence] ≤ 1). So an attacker who pads with
benign-looking calls and avoids decoys cannot be caught by any such score. Decoys are the signal that
padding cannot cheaply cancel.
