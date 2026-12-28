# Experiment E: IAM inline deny + S3 bucket policy together

Run 2026-11-22, us-east-2, 5 trials. Same script as Exp. D with `--with-iam`
(`aws/expD_resource_enforce.py`). Raw polls `data/expE_combined_enforce.json`, numbers
`figures/expE_numbers.txt`, figure `figures/expE_combined.png` (`scripts/expD_figure.py --with-e`).

## Model
Exp. D, plus the Step 3 identity deny (`Deny *` for `aws:userid = *:<session>`, inline on the role),
both applied at t = 0. Undo removes both. Test call is still `s3:GetObject`.

Prediction: IAM shuts about 90% at 8 s, the bucket policy shuts the rest at 32 s, open time ≈ 10 s;
undo slow (about 8 min, as for IAM on SSM).

## Result: the prediction was wrong

| | first refusal | full block | leak after 1st refusal | open time D_eff | undo complete |
|---|---|---|---|---|---|
| IAM only, on **SSM** (Step 3 v3) | 7.8 s | 415 / 430 s | 4.8% | 29.5 s | 469 / 491 s |
| bucket policy only, S3 (Exp. D) | 32.0 / 32.5 s | 32.0 / 32.5 s | 0% | 31.7 s | 2.1 / 30.1 s |
| IAM + bucket policy, S3 (Exp. E) | 32.2 / 32.3 s | 32.2 / 32.3 s | 0% (0/1978) | 31.9 s | 32.2 / 33.3 s |

(p50 / p95.) Gate: 13.4 + 32.3 = 45.7 s → Go, the same as Exp. D.

- **No 8 s step.** On S3 the IAM deny did nothing before 32 s. The open time is unchanged.
- **Undo is about 32 s in every trial.** No 8-minute tail. In Exp. D (bucket policy only), undo was 1–2 s in 3 of 5 trials.
  Here every trial waited about 32 s, so the IAM removal also showed up on S3 at about 32 s.

## What it means
- S3 appears to see **IAM changes too** on the same about-32 s clock, all at once, with no leak tail.
  One guess: S3 caches the caller's authorisation for about 30 s. This is not tested.
- If so, **Exp. D's speed-up may come from the service (S3 vs SSM), not from moving the deny to the
  resource.** Exp. D changed two things at once; the clean control (IAM deny alone, on S3) is missing.
- Practical reading so far: on S3, any session deny (IAM, bucket, or both) gives a clean block at about 32 s and
  undo in ≤ 33 s. Stacking them adds nothing.

## Limits
n = 5, one region, fresh buckets and roles, `GetObject` only. The about-32 s clock is measured, not explained.

## Next
- **Done (Exp. F):** IAM deny alone on S3 blocks at 31.5 / 31.8 s, 0% leak. The gain is per-service.
  See `notes/expF_iam_on_s3_control.md`.
- Control: IAM inline deny alone, on S3 (`step3`-style, test call `s3:GetObject`). If it also blocks
  at about 32 s, the gain is per-service, and every protected service needs its own timing.
