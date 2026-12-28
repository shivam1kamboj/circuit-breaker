# Phase 2, step 3: five AWS trials without source identity (2026-12-17)

Same test five times: `NO_SOURCE_IDENTITY=1 bash scripts/run_aws_experiment.sh demo` (explorer attacker,
1 call/s, us-east-2). Table: `figures/phase2_trials.txt` (made by `scripts/phase2_trials.py`). All five PASS;
teardown checked clean after each. Cost about $1.

Times are seconds after the first decoy read. Median and max over 5 trials (n = 5 gives no p95: the p95 of
5 values is just the largest).

| What | median | max |
|---|---|---|
| deny written by the detector | 6.2 | 10.9 |
| stolen session blocked, Secrets Manager | 12.4 | 16.2 |
| stolen session blocked, S3 | 11.9 | 15.0 |
| earlier hop (no source identity) blocked, Secrets Manager | 13.5 | 17.2 |
| chase: deny written after a new hop opens (5 real chases; corrected, see step 4 note) | 5.0 | 5.4 |
| last jewel read that worked | 9.1 | 12.5 |
| last Parameter Store read that worked | 13.5 | 37.7 |
| undo, first allowed after removal | 9.5 | 10.6 |
| undo, fully restored after removal | 342.1 | 391.7 |

- **Sibling:** 0 refused in 4,508 checks (four groups: Secrets Manager, S3, STS, the sibling's hop).
- **Damage:** 1 to 3 jewel reads worked per trial, all before the block on that trial's stolen session; none after.
- **STS** let the stolen session open new sessions until 260–291 s (4 trials). Each new session was chased and
  its reads refused. Trial 5: not measured; the watcher thread stopped at 190 s on a laptop network timeout
  (`ReadTimeoutError`, `data/step4_demo_20261217-171511.log`). Not "never blocked".
- **Parameter Store is slower and flaky.** It refused first at 15–20 s, but in 2 of 5 trials one read still
  worked later (34.4 s, 37.7 s), after refusals. Both were decoy parameters, so nothing real leaked, but a real
  parameter would have. Matches Exp. G (SSM is the slow service, 443.8 s). Per-service promise must say so.
- **Undo is about 340 s** in all five, against 126 s in run 2 (one trial, before the trust-policy deny). The
  spread is small (313–392 s), so run 2 looks like the outlier or the trust-policy rewrite adds time. Step 4
  will test this.

## Update (2026-12-17, T-003): all 8 trials, now in the evidence check
The three step 4 runs use the same test, so they count as trials 6 to 8 for the block and undo times (6 and 7
had the rejected "sign in again" cutoff on; 7 and 8 had a renewing attacker as well). `evidence/verify.py`,
part A2, recomputes them separately from `scripts/phase2_trials.py`; both agree.

Regression table, seconds after the first decoy read (run 2 = with source identity; run 3 = trial 1 of the 8):

| What | run 2 (n = 1) | run 3 (n = 1) | median (n = 8) | max (n = 8) |
|---|---|---|---|---|
| deny written | 8.6 | 5.4 | 6.9 | 10.9 |
| stolen session and its earlier hop, all blocked | 16.1 | 12.8 | 13.1 | 17.2 |
| STS stops opening sessions (corrected below: one of the 7 had a stall) | 290.3 | 287.6 | 289.0 (n = 6) | 290.9 (n = 6) |
| undo, first allowed after removal | 11.7 | 10.0 | 9.6 | 10.6 |
| undo, fully restored after removal | 126.2 | 343.3 | 339.4 | 391.7 |

- Sibling: 0 refused in 7,756 checks (8 trials).
- Strict deny (6 trials): no jewel read by the scripted attacker after the block. Three other reads still worked,
  one each in 3 trials, all decoys in Parameter Store, the latest at 71.4 s.

## The `direct` attacker (2026-12-17 22:07, n = 1): not stopped
`AUTO_STYLE=direct NO_SOURCE_IDENTITY=1 bash scripts/run_aws_experiment.sh demo`;
`data/step4_auto_20261217-221814.json`, `figures/step4_auto_direct.txt`. Teardown clean.
- It lists what is there (6 calls), then reads the jewels: secret at 8.1 s, S3 object at 9.2 s, and the secret again
  at 11.6 s through a role switch (seconds after its first call). It touched no decoy.
- **The breaker did nothing: no deny, 3 of 3 jewel reads worked, and the stolen session still worked 10 minutes
  later** (0 of 2,040 checks refused). Sibling: 0 of 2,040 refused.
- This follows from the design: the AWS detector acts only on a decoy read. It is the price of having so few false
  alarms, and it must be said plainly. The 8 explorer trials do not cover this attacker.
- A faster trigger alone would not have saved these reads: from trigger to block took 12.5 s (median, n = 8) on
  Secrets Manager, and the first jewel read came 8.1 s after the very first call. It could only have cut the
  access afterwards.
- Kept out of the medians above: with no decoy read there is no block time to measure.

## Overnight batch (2026-12-17 22:45 to 2026-12-18 02:13): 6 of 12 trials completed, n = 14
`caffeinate -is bash scripts/run_trials_batch.sh 12`. Eight trials started:
- Trials 1 to 5 and 7: completed, all PASS, teardown clean.
- Trial 6: lost. The laptop's network timed out while the detector log was read, before the record was saved.
  Teardown clean. Left out because there is no record, not because of its result.
- Trial 8: the AWS login expired during warm-up, so nothing was measured **and its teardown could not run**.
  The login was renewed at 22:45 but died close to 12 h after the sign-in of 14:16, so the new login probably
  reused the old browser session.

All 14 explorer trials, seconds after the first decoy read (undo: after removal). Still no p95: that needs 20.

| What | median | max |
|---|---|---|
| deny written | 5.6 | 10.9 |
| stolen blocked, Secrets Manager | 12.0 | 16.2 |
| stolen blocked, S3 | 10.8 | 15.0 |
| earlier hop blocked, Secrets Manager | 12.2 | 17.2 |
| undo, fully restored | 327.9 | 391.7 |

- Sibling: 0 refused in 13,296 checks. Strict deny (12 trials): no jewel read after the block; 4 late reads, all
  Parameter Store decoys.
- **Correction, STS.** In 4 trials the laptop's network stalled for 40 to 62 s right at STS's first refusal, so that
  time is unknown (the raw summaries say 259.8, 191.4, 117.5 and 308.3 s). With the trial whose watcher died, 9 of
  14 are usable: 285.1 to 291.4 s. The 259.8 s quoted earlier in this note is one of the bad ones.
- The stalls do not touch the block times (the earliest stall is 117 s in) or the undo times (no gap over 2 s).

## Final set (2026-12-18, 07:11 to 10:00): 6 more trials, n = 20, p50 and p95
`caffeinate -is bash scripts/run_trials_batch.sh 6`: 6 of 6 completed, all PASS, "nothing left" after each, no network
stalls. Trial 8's leftovers from the night were removed first. Figure: `figures/phase2_p50_p95.png`
(`scripts/phase2_figure.py`); table: `figures/phase2_trials.txt`; recomputed in `evidence/verify.py`, part A2.

Regression table, seconds after the first decoy read (undo: after removal). Run 2 = with source identity;
run 3 = trial 1 of the 20:

| What | run 2 (n = 1) | run 3 (n = 1) | p50 (n = 20) | p95 (n = 20) | max (n = 20) |
|---|---|---|---|---|---|
| deny written | 8.6 | 5.4 | 6.3 | 9.2 | 10.9 |
| stolen session blocked, Secrets Manager | 16.1 or less | 9.7 | 12.0 | 15.8 | 16.2 |
| stolen session blocked, S3 | 16.1 or less | 11.1 | 11.2 | 14.7 | 15.0 |
| earlier hop blocked, Secrets Manager | 16.1 | 12.8 | 12.7 | 15.2 | 17.2 |
| undo, first allowed | 11.7 | 10.0 | 9.3 | 11.2 | 11.7 |
| undo, fully restored | 126.2 | 343.3 | 327.9 | 380.8 | 391.7 |

- **Regression: none in the block.** Run 2's and run 3's block times lie inside the range of the 20.
- **What the p95 means.** With 20 values it lies between the two largest, so it is rough. Same region, account and
  scripted attacker (1 call/s) every time, over two days.
- **Which trials.** 19 of 20 PASS. All 20 count for the times, including the 2 with the rejected "sign in again" cutoff
  (one of them is the FAIL: its renewing attacker kept reading). Without those 2 (n = 18, so median and max only):
  Secrets Manager 12.0 / 16.2 s, S3 11.2 / 15.0 s, undo 327.2 / 391.7 s. Same picture.
- **Sibling:** 0 refused in 19,812 checks (20 trials).
- **After the block**, strict deny (18 trials): no jewel read by the scripted attacker; 4 late reads, one each in 4
  trials, all Parameter Store decoys, the latest at 71.4 s. No p95 for Parameter Store: it is read only now and then.
- **STS** stops opening new sessions after 280.0 to 291.4 s (15 usable trials of 20; no p95, n < 20).
- **Undo comes in two kinds.** 18 trials took 310 to 392 s; two took 19.9 and 75.1 s. The checks stop after 60 s without
  a refusal. In the slow trials about 30% of checks are refused up to 300 s, and before 300 s access never stayed open
  longer than about 17 s, so the two fast ones did settle early. One stray later refusal cannot be excluded. The cause
  is not known. This also answers run 2's 126 s: it is unusual, but undo can be fast. Promise "up to about 6.5 minutes".
