# T-004: undo against a target

2026-12-22. Laptop only: the 20 AWS trials of 2026-12-17/18 and Exp. G. No new AWS run.
Numbers: `evidence/verify.py`, part A4. Figure: `figures/undo_recovery.png` (`scripts/undo_figure.py`). Tests: `tests/test_undo.py`.
All times are seconds after the block is removed, on Secrets Manager.

## Answer first
| Target (2026-12-22) | p50 | p95 | max | Trials that met it |
|---|---|---|---|---|
| first call back within 15 s | 9.3 | 11.2 | 11.7 | **20 of 20** |
| full recovery within 6.5 min (390 s) | 327.9 | 380.8 | 391.7 | **19 of 20** (one missed by 1.7 s) |

- **Met at the p95 of these 20 trials, not in every trial.** In the older Exp. G runs, 3 of 5 met 390 s; the slowest took 465.3 s.
  So "typically within 6.5 minutes" is supported; "always within" is not.
- **Undo did not get shorter.** This ticket sets a target and describes the recovery better; it does not speed it up.
- **The cause is only partly answered.** See below: one earlier conclusion of ours was too strong.

## What the recovery looks like
"Fully restored" is the time of the *last* refused check, so one stray refusal sets it. The 20 trials together:

| Window | Checks refused |
|---|---|
| 60 to 180 s | 25.4% |
| 180 to 300 s | 25.7% |
| after 320 s | 0.5% |

The rate stays flat, then stops. That fits a mix of AWS servers, about a quarter of them still using the old policy until
about 5 minutes have passed. The mix of servers is our inference; the rates are measured.

**What a person would notice.** After the first call back, someone who keeps trying (about 3 tries a second) waited at most
6.0 s for a call that works (p95 4.1 s, n = 20); in Exp. G at most 17.2 s (n = 5). This needs retries. A script that stops
at its first refusal can fail at any point in the 5 minutes. Only one read call on one service was tested.

## The cause: what the data rules out, and what it does not
Our notes said the trust-policy deny is not the cause, because Exp. G was as slow without one. Looking at the shape:

| | 20 trials | Exp. G (5) |
|---|---|---|
| trust-policy deny and hop denies | yes | no |
| block up before the undo | 482 to 719 s | up to 129 s |
| refused 60 to 180 s | 25.4% | 23.0% |
| refused 180 to 300 s | 25.7% | 3.9% |

- **Shown:** a slow undo does not need our trust-policy deny.
- **Not shown:** that the trust-policy deny adds nothing. Without it the slow part ended about 100 s sooner. But the block
  was also up for much less time, and either difference could explain it.
- **A single 5-minute timer started by the block does not fit both.** It would end about 300 s after the block: right for most of
  Exp. G, wrong for the 20 trials, which recover about 310 s after the *removal*.
- Two of the 20 trials recovered in 19.9 s and 75.1 s. Nothing we recorded explains them.

**What would settle it:** AWS trials with the trust-policy deny on and off, and the block up equally long. If the deny
costs about 100 s, dropping it shortens undo, and run 3 showed it did not help the block.

## Limits
One region, one account, two days, one test call. With n = 20 the p95 lies between the two largest values. Checks stop after 60 s
without a refusal, so a later stray refusal would be missed.
