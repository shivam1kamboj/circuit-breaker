# Circuit Breaker PoC: the evidence

Every headline number below is recomputed from raw data in `data/` by `verify.py` (independent of the code that produced it). Run `python verify.py` to check them yourself.

**Result: 96 of 96 claims recomputed and matched.**

## A. The breaker on AWS (Step 4): run 2, with the role-hop fix, one trial

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Detector wrote the block by itself (no human), s after the decoy read | 8.6 | 8.61 | OK | `data/step4_auto_20261216-130712.json` |
| Stolen session fully blocked (Secrets Manager and S3), s | 16.1 | 16.15 | OK | `data/step4_auto_20261216-130712.json` |
| Session the attacker opened by switching roles, fully blocked, s | 16.1 | 16.15 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, Secrets Manager: checks | 217 | 217 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, Secrets Manager: refused | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, S3: checks | 217 | 217 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, S3: refused | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, opening sessions (STS): checks | 217 | 217 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, opening sessions (STS): refused | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, its own role switch, Secrets Manager: checks | 217 | 217 | OK | `data/step4_auto_20261216-130712.json` |
| Colleague's session on the same role, its own role switch, Secrets Manager: refused | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Attacker reads that worked after the block | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Jewel-secret reads that worked (all before the block) | 2 | 2 | OK | `data/step4_auto_20261216-130712.json` |
| Jewel-secret reads that worked after the block | 0 | 0 | OK | `data/step4_auto_20261216-130712.json` |
| Attacker calls that worked between the decoy read and the block | 10 | 10 | OK | `data/step4_auto_20261216-130712.json` |
| STS kept letting the stolen session open new sessions until, s | 290.3 | 290.3 | OK | `data/step4_auto_20261216-130712.json` |
| Role switches that still worked after the block (each new session refused) | 10 | 10 | OK | `data/step4_auto_20261216-130712.json` |
| Undo: first allowed call after the block is removed, s | 11.7 | 11.73 | OK | `data/step4_auto_20261216-130712.json` |
| Undo: fully restored (Secrets Manager), s | 126.2 | 126.16 | OK | `data/step4_auto_20261216-130712.json` |

## B. The breaker on AWS (Step 4): run 1, before the role-hop fix, one trial

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Detector wrote the block by itself, s after the decoy read | 6.4 | 6.35 | OK | `data/step4_auto_20261215-201847.json` |
| Stolen session fully blocked (Secrets Manager and S3), s | 14.7 | 14.68 | OK | `data/step4_auto_20261215-201847.json` |
| Colleague's session, Secrets Manager: checks / refused | 85 | 85 | OK | `data/step4_auto_20261215-201847.json` |
| Colleague's session, Secrets Manager: refused | 0 | 0 | OK | `data/step4_auto_20261215-201847.json` |
| Colleague's session, S3: refused | 0 | 0 | OK | `data/step4_auto_20261215-201847.json` |
| The gap this run found: role switches that worked after the block | 6 | 6 | OK | `data/step4_auto_20261215-201847.json` |

## A2. The breaker on AWS (Phase 2): twenty trials, sessions without source identity

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Trials | 20 | 20 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Detector wrote the block by itself, s after the decoy read: p50 of 20 | 6.3 | 6.29 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Detector wrote the block by itself, s after the decoy read: p95 of 20 | 9.2 | 9.16 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Detector wrote the block by itself, s after the decoy read: max of 20 | 10.9 | 10.92 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, Secrets Manager, s: p50 of 20 | 12 | 11.98 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, Secrets Manager, s: p95 of 20 | 15.8 | 15.79 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, Secrets Manager, s: max of 20 | 16.2 | 16.2 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, S3, s: p50 of 20 | 11.2 | 11.15 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, S3, s: p95 of 20 | 14.7 | 14.66 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Stolen session fully blocked, S3, s: max of 20 | 15 | 14.95 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Session opened earlier by a role switch, fully blocked, s: p50 of 20 | 12.7 | 12.66 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Session opened earlier by a role switch, fully blocked, s: p95 of 20 | 15.2 | 15.18 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Session opened earlier by a role switch, fully blocked, s: max of 20 | 17.2 | 17.2 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: first allowed call after the block is removed, s: p50 of 20 | 9.3 | 9.31 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: first allowed call after the block is removed, s: p95 of 20 | 11.2 | 11.23 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: first allowed call after the block is removed, s: max of 20 | 11.7 | 11.71 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: fully restored (Secrets Manager), s: p50 of 20 | 327.9 | 327.92 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: fully restored (Secrets Manager), s: p95 of 20 | 380.8 | 380.82 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: fully restored (Secrets Manager), s: max of 20 | 391.7 | 391.72 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Undo: trials fully restored in under 100 s (the other 18 took 310 s or more) | 2 | 2 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Colleague's session and its role switch: checks, all trials | 19812 | 19812 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Colleague's session and its role switch: refused, all trials | 0 | 0 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Trials where the time STS stopped opening sessions is known (network stalls in the others) | 15 | 15 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| STS let the stolen session open new sessions until, s: min of 15 | 280 | 280 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| STS let the stolen session open new sessions until, s: max of 15 | 291.4 | 291.42 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Trials with the strict block (our default) | 18 | 18 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Strict block: everything the attacker held fully blocked (both services), s: max of 18 | 17.2 | 17.2 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Strict block: the scripted attacker's jewel reads that worked after the block, 18 trials | 0 | 0 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Strict block: other reads that still worked after the block, 18 trials | 4 | 4 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| ... of which decoys in Parameter Store (the slow service) | 4 | 4 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| ... the latest of them, s | 71.4 | 71.36 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Attacker renewing every 2 s, strict block, one trial: sessions opened after the block was written | 96 | 96 | OK | `data/step4_auto_20261217-212040.json` |
| Attacker renewing every 2 s, strict block: how many of them read the jewel | 2 | 2 | OK | `data/step4_auto_20261217-212040.json` |
| Attacker renewing every 2 s, strict block: last jewel read that worked, s | 12 | 12.02 | OK | `data/step4_auto_20261217-212040.json` |
| Attacker renewing every 2 s, rejected 'sign in again' block (this trial FAILED), one trial: sessions opened after the block was written | 105 | 105 | OK | `data/step4_auto_20261217-202639.json` |
| Attacker renewing every 2 s, rejected 'sign in again' block (this trial FAILED): how many of them read the jewel | 105 | 105 | OK | `data/step4_auto_20261217-202639.json` |
| Attacker renewing every 2 s, rejected 'sign in again' block (this trial FAILED): last jewel read that worked, s | 295.6 | 295.59 | OK | `data/step4_auto_20261217-202639.json` |

## A3. The limit: an attacker that goes straight to the jewels and reads no decoy, one trial (NOT STOPPED)

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Decoys the attacker touched | 0 | 0 | OK | `data/step4_auto_20261217-221814.json` |
| Blocks written by the breaker | 0 | 0 | OK | `data/step4_auto_20261217-221814.json` |
| Jewel reads by the attacker that worked (all it tried) | 3 | 3 | OK | `data/step4_auto_20261217-221814.json` |
| First jewel read, s after the attacker's first call | 8.1 | 8.1 | OK | `data/step4_auto_20261217-221814.json` |
| Last jewel read, s after the attacker's first call | 11.6 | 11.64 | OK | `data/step4_auto_20261217-221814.json` |
| Checks of the stolen session and its role switch over 10 minutes | 2040 | 2040 | OK | `data/step4_auto_20261217-221814.json` |
| ... of which refused (its access stayed open) | 0 | 0 | OK | `data/step4_auto_20261217-221814.json` |
| Colleague's session and its role switch: checks | 2040 | 2040 | OK | `data/step4_auto_20261217-221814.json` |
| Colleague's session and its role switch: refused | 0 | 0 | OK | `data/step4_auto_20261217-221814.json` |

## A4. Undo on Secrets Manager against the target (first call within 15 s, full recovery within 6.5 min)

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Trials of 20 with the first call back within 15 s | 20 | 20 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Trials of 20 fully restored within 390 s (one MISSED: 391.7 s) | 19 | 19 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Older runs (Exp. G) fully restored within 390 s, of 5 (two MISSED) | 3 | 3 | OK | `data/expG_secrets.json` |
| Older runs (Exp. G), slowest full recovery, s | 465.3 | 465.31 | OK | `data/expG_secrets.json` |
| Checks refused 60 to 180 s after the removal, %, 20 trials together | 25.4 | 25.42 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Checks refused 180 to 300 s after the removal, % | 25.7 | 25.71 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Checks refused later than 320 s after the removal, % | 0.5 | 0.49 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| Same service without a trust-policy deny (Exp. G): refused 60 to 180 s, % | 23 | 22.96 | OK | `data/expG_secrets.json` |
| Same service without a trust-policy deny (Exp. G): refused 180 to 300 s, % | 3.9 | 3.86 | OK | `data/expG_secrets.json` |
| How long the block was up before the undo, s: shortest of 20 | 482 | 482.2 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| How long the block was up before the undo, s: longest of 20 | 719 | 718.55 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| How long the block was up before the undo in Exp. G, s: longest of 5 | 129 | 129.37 | OK | `data/expG_secrets.json` |
| After the first call back, longest wait for a call that works (about 3 tries/s), s: p95 of 20 | 4.1 | 4.14 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| After the first call back, longest wait for a call that works, s: max of 20 | 6 | 5.98 | OK | `step4_auto_2026121[78]-*.json (20 explorer files in data/)` |
| The same in the older runs (Exp. G), s: max of 5 | 17.2 | 17.16 | OK | `data/expG_secrets.json` |

## C. The clock: how fast AWS enforces a block, per service (5 trials each)

| Claim | Stated | Recomputed | Check | Source |
|---|---|---|---|---|
| Detection delay (API call to our detector), calls seen | 50 | 50 | OK | `data/step3_unique_sent.json, data/step3_unique_seen.json` |
| Detection delay, p95, s | 13.4 | 13.37 | OK | `data/step3_unique_seen.json` |
| Time to contain, Secrets Manager: p95 detect + p95 full block, s | 22.3 | 22.31 | OK | `data/expG_secrets.json` |
| Undo, Secrets Manager: p50 time until the last refused call, s | 350.5 | 350.53 | OK | `data/expG_secrets.json` |
| Time to contain, S3: p95 detect + p95 full block, s | 45.2 | 45.21 | OK | `data/expF_iam_on_s3.json` |
| Undo, S3: p50 time until the last refused call, s | 31 | 31.03 | OK | `data/expF_iam_on_s3.json` |
| Time to contain, DynamoDB: p95 detect + p95 full block, s | 313.9 | 313.83 | OK | `data/expG_dynamodb.json` |
| Undo, DynamoDB: p50 time until the last refused call, s | 179.6 | 179.57 | OK | `data/expG_dynamodb.json` |
| Time to contain, SSM: p95 detect + p95 full block, s | 443.8 | 443.78 | OK | `data/step3_enforce_v3.json` |
| Undo, SSM: p50 time until the last refused call, s | 468.8 | 468.85 | OK | `data/step3_enforce_v3.json` |

## E. Claims from the laptop model and the proof (re-run with the repository)

| Claim | Kind | Where | How to re-run |
|---|---|---|---|
| False lockout of a normal session is at most e^-h per session (proof: Ville's inequality); simulation stays under it: 4.3e-04 against 1e-03 at h = ln 1000 (200,000 sessions of 400 calls) | proof + laptop model | `notes/step2_evidence_and_race.md, figures/step2b_padding_numbers.txt` | `pytest tests/test_evidence.py; python scripts/step2b_padding_figure.py` |
| A noisy attacker is flagged after 9.2 calls on average (p95 19) at h = ln 1000 | laptop model | `figures/step2_numbers.txt` | `python scripts/step2_figure.py` |

Commands in the last column run in the full repository, not in this folder.

## What we do not claim

- Protection from an attacker that never reads a decoy: the breaker does not act (part A3, one trial).
- A precise p95: with 20 trials (part A2) it lies between the two largest values. All ran in one region, on one account, over two days, with one scripted attacker at 1 call/s.
- That every undo ends within 6.5 minutes: 1 of 20 trials and 2 of 5 older runs took longer (part A4).
- Why the undo is slow: we measured the pattern, not the cause. It is slow without our trust-policy deny too, but ended about 100 s sooner there, so that deny is not ruled out as part of it (part A4).
- That real normal traffic matches our model of normal sessions (P0): no production data yet.
- Protection for IAM user keys (long-term keys): only role sessions are contained.
- Containment on roles made by IAM Identity Center: not tested yet.
- That Parameter Store is shut as fast as Secrets Manager: late reads got through in 4 of 18 trials. It has no p95 here: the attacker reads it only now and then.
- That DynamoDB and SSM are protected fast: their blocks take 5 to 7 minutes.

## Figures

![Phase 2: block and undo times in 20 AWS trials, p50 and p95 per service](figures/phase2_p50_p95.png)  
*Phase 2: block and undo times in 20 AWS trials, p50 and p95 per service*
![Undo on Secrets Manager: share of calls still refused after the block is removed](figures/undo_recovery.png)  
*Undo on Secrets Manager: share of calls still refused after the block is removed*
![Step 3: detection delay on AWS and the race against the clock](figures/step3_real_clock.png)  
*Step 3: detection delay on AWS and the race against the clock*
![Exps. D to G: time to contain per AWS service](figures/expG_service_clock.png)  
*Exps. D to G: time to contain per AWS service*
![Step 2: the evidence score and its false-lockout cap (laptop model)](figures/step2_evidence_race.png)  
*Step 2: the evidence score and its false-lockout cap (laptop model)*

## What is in this folder

- `verify.py`: recomputes every claim in parts A to C from data/ and writes this page
- `data/`: raw records of every AWS run (account number removed)
- `figures/`: figures and the numbers files the experiments printed (step4_auto_explorer*.txt: the two breaker runs)
- `notes/`: method and results of each experiment

## How the data was collected

- AWS account: a personal test account, region us-east-2. The account number is replaced by 000000000000 in these copies; nothing else was changed.
- Step 4 runs: `scripts/run_aws_experiment.sh demo` (setup, warm-up, the breaker armed, the scripted attacker and a sibling session, undo, teardown, a check that nothing is left). Logs: `data/step4_demo_*.log` (runs 1 and 2). Method: `notes/step4_autocontain.md`.
- Clock experiments (Step 3, Exps. D to G): a fresh role per trial, one call every 0.2 s until the block and the undo settle. Method: `notes/step3_real_clock.md`, `notes/expG_service_clock.md`.
- Times are measured from the attacker's first decoy read (Step 4) or from the moment the block is written (clock experiments). p95 = numpy's linear percentile over the trials.
