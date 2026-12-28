# Step 3: the real clock (detection half)

Path: API call → CloudTrail → EventBridge rule → Lambda, AWS us-east-2, 2026-11-19.
Test call: `ssm:PutParameter`. Delay = Lambda run time − call send time, matched by request id.
Clocks: Mac and Lambda both use network time; skew is well under the seconds measured.

| Run | Calls seen | p50 | p95 | max |
|---|---|---|---|---|
| unique: call i writes `/cbpoc/ping-i` | 50/50 | 8.1 s | 13.4 s | 16.3 s |
| same: every call writes `/cbpoc/ping` | 14/50 | 6.2 s | 10.7 s | 10.8 s |

**Repeated writes to one resource were mostly not delivered to EventBridge**, though CloudTrail
recorded all 50 (checked with `lookup-events`, request ids match). The 14 delivered were spread
through the run, and none arrived late (waited 20 min). The exact rule AWS applies is not known yet.

Consequence for the breaker: an attacker repeating one call on one resource can be under-counted
on this path. The evidence score should not assume every call is seen; a backup path (CloudTrail
log files, or CloudTrail Lake) can recount later.

On the Step 2 phase diagram, detection alone at p50 = 8 s keeps 90% containment up to about
4 calls/s. Enforcement delay is still to add.

# Enforcement half

## v3: fresh role per trial (2026-11-21, 5 trials)

Method: each trial creates a new role allowed to read one SSM parameter, waits until a session of it
works, then applies one inline deny for that session only (`aws:userid` ends in its session name).
No policy is ever replaced. The session calls `ssm:GetParameter` every 0.2 s; every poll is stored.
Fully blocked = every call refused for 60 s after the first refusal; cutoff 900 s.
Undo: delete the deny, then time the first allowed call and the last refused call (same 60 s / 900 s rule).
Raw: `data/step3_enforce_v3.json`. Summary: `figures/step3_enforcement.txt`. Code: `aws/step3_enforcement.py`.

| | p50 | p95 |
|---|---|---|
| First refusal | 7.8 s | 8.0 s |
| Full block | 415 s | 430 s (cut off at 900 s: 0/5) |
| Leak share = allowed / total after first refusal | 4.9% | 6.3% (361/7,498 polls) |
| Undo: first allowed call | 8.6 s | 13.4 s |
| Undo: last refused call | 469 s | 491 s |

All polls after the deny: 7,617 total, 480 allowed, 119 of them before the first refusal.

**Answer to the open question: the leak is not a test artefact of policy churn.** A deny applied once to a
fresh role still lets about 1 call in 20 through for about 7 minutes. The ~4 s figure in published
work matches our first refusal (8 s including our polling), not full consistency.

Shape (30 s bins, all 5 trials alike):
- after the deny, ~90% of calls are refused from 8 s on; the allowed ~5% thin out until ~400 s;
- after the undo, only ~10% are allowed at 8 s; refusals fall roughly linearly to zero at ~470 s.
So both directions take ~7 min to finish, but the deny starts mostly-on and the undo starts mostly-off.
Hypothesis (not tested): a fast push reaches most AWS servers in seconds, the rest refresh on a
~7 min cycle.

The old 120 s / 15 s-quiet run (below) under-counted: gaps between leaked calls can exceed 15 s, so
some of its "fully blocked" trials were only quiet gaps.

**Phase 1 gate:** p95 detect 13.4 s (writes) + p95 full block 430 s = 444 s → **Adjust**
(60 s to 10 min). Detection of decoy reads (Change 2) may change the first term.

On the Step 2 diagram (medians): detection 8.1 s + first refusal 7.8 s = 16 s → 90% containment up
to 2.1 calls/s. With full block, 423 s → only up to 0.08 calls/s. A contained attacker is mostly
stopped at 8 s, but a fast one still gets ~5% of its calls through for minutes.

## v2: one shared role, policy replaced each trial (2026-11-19, 20 trials, superseded)

Same deny, but every trial replaced the same inline policy; cutoff 120 s, quiet window 15 s.
First refusal p50 7.8 s, p95 8.6 s; 8/20 "fully blocked" (last allowed 18 to 96 s); 12/20 still
leaking at 120 s. Data: `data/step3_enforce.json`, `figures/step3_enforcement_v2_shared_role.txt`.
A first run that stopped at the first refusal (`data/step3_enforce_v1_first_refusal.json`) saw the
same ~8 s and missed the leaks.
