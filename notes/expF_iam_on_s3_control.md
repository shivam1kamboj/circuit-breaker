# Experiment F: IAM inline deny alone, on S3 (the control for Exp. D)

Run 2026-11-22, us-east-2, 5 trials. `aws/expD_resource_enforce.py --iam-only`. Raw polls
`data/expF_iam_on_s3.json`, numbers `figures/expF_numbers.txt`, figure `figures/expF_control.png`
(`scripts/expD_figure.py --with-f`).

## Model
The Step 3 identity deny (inline on the role, `Deny *` for `aws:userid = *:<session>`), **no** bucket
policy. Test call `s3:GetObject` instead of `ssm:GetParameter`. Everything else as Exp. D.
One change against Step 3 (the service), one change against Exp. D (the deny location).

## Result

| | first refusal | full block | leak after 1st refusal | open time | undo complete |
|---|---|---|---|---|---|
| IAM deny, on **SSM** (Step 3 v3) | 7.8 / 8.0 s | 415 / 430 s | 4.8% | 29.5 s | 469 / 491 s |
| IAM deny, on **S3** (Exp. F) | 31.5 / 31.8 s | 31.5 / 31.8 s | 0% (0/1984) | 31.2 s | 31.0 / 32.7 s |
| bucket policy, S3 (Exp. D) | 32.0 / 32.5 s | 32.0 / 32.5 s | 0% | 31.7 s | 2.1 / 30.1 s |
| IAM + bucket policy, S3 (Exp. E) | 32.2 / 32.3 s | 32.2 / 32.3 s | 0% | 31.9 s | 32.2 / 33.3 s |

(p50 / p95.) Gate on S3: 13.4 + 31.8 = 45.2 s → Go.

## What it means
- **The service sets the clock, not the deny location.** The same IAM deny gives an 8 s start plus a
  7-minute leaking tail on SSM, and a clean step at about 32 s on S3. On S3, IAM deny, bucket policy, or both
  all behave the same.
- Exp. D's claim "resource-based deny blocks faster" is **not supported**. The correct claim: "on S3, a
  session deny blocks fully at about 32 s with no leak, whichever policy holds it".
- Only difference on S3: undo of a bucket policy alone was sometimes 1–2 s (3/5); any IAM change
  undid at about 31 s.
- The total open time is about 30 s in every case, SSM included. On SSM the leak is spread over 7 min; on S3 it
  all comes in the first 32 s.
- Consequence: the enforcement delay must be **measured per protected service**. One
  number for "AWS" is wrong. S3 (likely where decoys and jewels sit) passes the gate; SSM does not.

## Limits
n = 5 per arm, one region, fresh roles and buckets, read calls only. Why S3 uses an about-32 s clock is not
known (a guess: an authorisation cache refreshed about every 30 s). Other services (Secrets Manager, KMS,
DynamoDB) are not measured.
