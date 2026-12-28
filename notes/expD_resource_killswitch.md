# Experiment D: kill switch on the resource (S3 bucket policy) vs on the role (IAM inline deny)

Run 2026-11-21, us-east-2, 5 trials. Script `aws/expD_resource_enforce.py`, raw polls
`data/expD_resource_enforce.json`, numbers `figures/expD_numbers.txt`, figure
`figures/expD_killswitch_tail.png` (`scripts/expD_figure.py`).

## Model
Same design as Step 3 v3 (`aws/step3_enforcement.py`), one change: where the deny lives.
- Fresh role + fresh bucket (one tiny object) + one session per trial. The role's allow never changes.
- Kill switch: `put_bucket_policy` with `Deny s3:GetObject` when `aws:userid` matches `*:<session>`.
- Undo: `delete_bucket_policy`. Poll `GetObject` every 0.2 s (≈ 0.3 s per poll with the call itself).
- Stop each phase after a **120 s** quiet window (Step 3 used 60 s) or 900 s. No trial hit the cutoff.

## Result

| | IAM inline deny (Step 3 v3) | S3 bucket-policy deny (Exp. D) |
|---|---|---|
| first refusal p50 / p95 | 7.8 / 8.0 s | 32.0 / 32.5 s |
| full block p50 / p95 | 415 / 430 s (60 s quiet; lower bound) | **32.0 / 32.5 s** |
| leak share after first refusal | 4.8% (361/7498) | **0% (0/1992)** |
| open time D_eff = ∫ p_allow dt | mean 29.5 s (21–38) | mean 31.7 s (31.3–32.2) |
| undo complete p50 / p95 | 469 / 491 s | **2.1 / 30.1 s** |

**Phase 1 gate:** 13.4 s (p95 detect) + 32.5 s (p95 full block) = **45.9 s → Go** (≤ 60 s), with a
14 s margin.

## What it means
- The bucket policy is a clean step: fully open until about 32 s, then fully shut. No tail at all.
  The IAM deny shuts most of the door at 8 s, then leaks for about 7 minutes.
- **The total leak is about the same** (D_eff 31.7 s vs 29.5 s). An attacker at v calls/s gets about
  v × 30 calls through either way. The gain is a *bounded*, predictable delay, not fewer leaked calls.
  (This D_eff matches Experiment A's IAM value of 29.85 s.)
- Undo comes in two kinds: about 1 to 2 s (3 trials) or about 30 s (2 trials). A false containment
  costs about 30 s at worst, not about 8 minutes.
- The 32 s first refusal varied by only 0.85 s across trials. That looks like a fixed policy-cache
  refresh in S3. This is a guess; it is not tested.

## Limits (honest)
- **Confound (found in Exp. E, 2026-11-22):** this test changed two things at once: the service
  (SSM → S3) and where the deny lives (role → bucket). Exp. E (IAM + bucket policy) also blocked at
  about 32 s with undo about 32 s, so the IAM deny on S3 may behave the same. The control (IAM deny
  alone, on S3) is not run yet. See `notes/expE_combined_killswitch.md`.
  **Resolved by Exp. F (2026-11-22):** the IAM deny alone on S3 also blocks at about 32 s with 0% leak. The
  speed-up comes from the service (S3), not the deny location. See `notes/expF_iam_on_s3_control.md`.
- n = 5, one region, one bucket per trial, fresh buckets. A long-lived, busy bucket was not tested.
- A bucket policy protects **only that bucket**. The IAM deny covered `Action: *` on everything. So the
  resource kill switch must go on every protected resource (for example the decoy and jewel buckets).
  Paired with IAM, it gives fast full blocking where it matters.
- Only `s3:GetObject` was tested. Secrets Manager, KMS key policies and SCPs are untested.
- Detection p95 (13.4 s) comes from write events (Step 3). Decoy *reads* need data events, which
  were not measured here.

## Next
- Best of both: IAM deny (8 s, mostly shut) + bucket policy on protected buckets (32 s, fully shut).
  Expected open time ≈ 8 s + 0.1 × 24 s ≈ 10 s on those buckets. Test it.
- Repeat with more trials and a long-lived bucket to check that the 32 s step is stable.
