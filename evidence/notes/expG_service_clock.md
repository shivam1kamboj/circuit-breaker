# Experiment G: the same IAM session deny on Secrets Manager and DynamoDB

Run 2026-11-22, us-east-2, 5 trials per service, run in parallel. `aws/expG_service_clock.py`.
Raw polls `data/expG_{secrets,dynamodb}.json`, numbers `figures/expG_{secrets,dynamodb}_numbers.txt`,
figure `figures/expG_service_clock.png` (`scripts/expG_figure.py`).

## Model
The Step 3 IAM inline session deny alone (no resource policy). Fresh role and fresh resource per
trial. Test call `secretsmanager:GetSecretValue` or `dynamodb:GetItem`, polled every 0.2 s.
120 s quiet window, 900 s cutoff. No trial hit the cutoff.

## Result: four services, four clocks (p50 / p95)

| service (test call) | first refusal | full block | leak after 1st refusal | open time | undo complete | gate (13.4 s + p95 full block) |
|---|---|---|---|---|---|---|
| SSM `GetParameter` (Step 3 v3) | 7.8 / 8.0 s | 415 / 430 s | 4.8% | 29.5 s | 469 / 491 s | ≥ 444 s, Adjust |
| S3 `GetObject` (Exp. F) | 31.5 / 31.8 s | 31.5 / 31.8 s | 0% | 31.2 s | 31.0 / 32.7 s | 45.2 s, **Go** |
| Secrets Manager `GetSecretValue` | 8.0 / 8.9 s | **8.1 / 8.9 s** | 0.3% (3/1149) | 7.8 s | 350 / 462 s | 22.3 s, **Go** |
| DynamoDB `GetItem` | 300.4 / 300.5 s | 300.4 / 300.5 s | 0% | 300.1 s | 180 / 180 s | 313.9 s, Adjust |

## What it means
- **Secrets Manager is the best kill switch measured.** It is fully shut at about 8 s, with 3 stray calls in
  one trial. Its undo is slow (3.5 to 8 min, like SSM): a false alarm on secrets costs minutes.
- **DynamoDB holds the door open for exactly 5 minutes** (300.2 to 300.5 s in all 5 trials), then shuts
  cleanly. Undo comes in exact steps too (120 s once, 180 s four times). This looks like a fixed
  authorisation cache with a minute grid. It is a guess and is not tested.
- The S3 and DynamoDB steps are so regular that they look like cache timers, not propagation.
- **Consequence:** time to contain must be promised per service. With 13.4 s detection: Secrets
  Manager about 22 s, S3 about 45 s (both Go); DynamoDB about 314 s, SSM about 444 s (both Adjust). For DynamoDB,
  a session deny alone cannot meet a 60 s promise.

## Limits
n = 5 per service, one region, fresh resources and sessions, one read call per service. Writes, other
regions, long-lived sessions and the reason for each clock are untested.
This ended the clock experiments.
