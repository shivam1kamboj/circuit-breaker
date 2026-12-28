# Runbook: Step 4 service experiment (service with decoys, Change 2 folded in)

**Status:** the `demo` run below made every record in `data/step4_auto_*.json` (15 to 18 December 2026). The
longer `all` run has only been checked offline under moto (a local fake of the AWS APIs):
`tests/test_step4_service_offline.py`, `tests/test_step4_autocontain.py`.

## What it does
1. Builds a small real service in us-east-2: a Lambda that runs every minute. Each run reads one SSM
   parameter, reads one secret, lists objects, reads one object and writes two. This is real normal traffic.
2. Puts fake crown jewels next to it (one secret, one object, one role), plus decoys with plausible
   names (a secret holding a powerless key, a role with no permissions, an object, an SSM parameter).
3. Detection path for decoy reads: CloudTrail → EventBridge rules (with the read-only opt-in) →
   detector Lambda. It times 50 reads of each decoy type and matches them by request id (Change 2).
4. A scripted attacker steals a session, lists what it can and reads targets (explorer: at random;
   direct: straight to the jewels). Containment is then triggered by hand: a session-scoped deny,
   timed to first refusal, full block and undo.
5. Exports the service's own CloudTrail events and compares its call mix with the assumed benign model P0.

Code: `aws/step4_service.py`. Driver: `scripts/run_aws_experiment.sh`.

## Prerequisites
- Personal sandbox account, region us-east-2, signed in: `aws login --region us-east-2 --remote`.
  The run takes about 2 h, so the credentials must stay valid that long. The stolen and contained
  sessions are created inside the run and last at most 1 h each, which is enough.
- `.venv` with `requirements.txt` (boto3). For the offline tests, also `requirements-dev.txt` (moto).
- The file `.run_mode` must contain `aws` (`echo aws > .run_mode`). The wrapper
  refuses to do anything otherwise.
- No other `cbpoc-svc` resources in the account (`bash scripts/run_aws_experiment.sh check`).

## One command
```bash
bash scripts/run_aws_experiment.sh all        # ~2 h, ~$0.01 to $0.25
```
This runs the stages below in order and logs to `data/step4_run_<timestamp>.log`. A shell `trap`
runs teardown and check even if a stage fails or you press Ctrl-C once. If check still finds
something, the script waits 120 s, tears down again, and exits with code 3.

## Core test with the breaker armed (`demo`, about 20 min, a few cents)
```bash
bash scripts/run_aws_experiment.sh demo
```
setup → warmup (one decoy read per type with your own credentials, wait until the detector sees it)
→ auto → teardown → check, logged to `data/step4_demo_<timestamp>.log`. `auto` is:
1. `arm`: the detector Lambda switches from observe to contain (`MODE=contain`).
2. `attack-auto`: a fresh entry role, two sessions of it: **stolen** (the attacker, 60 random reads at
   1 call/s) and **sibling** (the legitimate user of the same role), each with its own source
   identity (a tag AWS copies into every role a session switches to). Each also opens a role hop
   onto the jewel role. Every second: both sessions on Secrets Manager, S3 and STS, both hops on the
   jewel secret. When the attacker reads a decoy, the detector itself writes a deny for exactly that
   session (`aws:userid`), plus a deny for its source identity on every other project role, so its
   role hops are blocked too. No human step.
3. `release`: the operator removes the denies from every role (the undo) and the time until the
   session works again is measured; the fresh role is deleted.
4. `disarm`.

Safety: the detector may only act on roles under `/cbpoc-svc/` named `cbpoc-svc-*`, never its own
role, in its code (`SCOPE`, `EXCLUDE`) and in its IAM permission (`iam:PutRolePolicy` on those roles,
denied on its own). Your own credentials are never touched; the service's role gets only the
source-identity deny, which matches attacker sessions only. Teardown and check run even if a stage fails.

Output: `data/step4_auto_<timestamp>.json` (every call and check) and `figures/step4_auto_explorer.txt`:
first decoy touch → detector saw it → deny written → stolen session refused (Secrets Manager, S3) →
sibling checks and refusals → attacker calls that worked after the decoy touch → undo time, and
**PASS = deny written, every attacker read blocked (stolen session and its hop), no sibling check
(session or hop) ever refused.** The STS clock (how long the stolen session can still open sessions)
is reported, not required.
Expected from Exps. D–G: Secrets Manager blocked about 22 s after the decoy touch (13.4 s detect p95,
measured on write events; decoy *reads* are unmeasured), S3 about 45 s.

## Stages (time and cost are estimates)
| Stage | Command | Wall clock | What it writes |
|---|---|---|---|
| setup | `bash scripts/run_aws_experiment.sh setup` | 2 to 4 min | prints the plan and the cost estimate (`figures/step4_cost_estimate.txt`) |
| detect | `... detect` | 5 to 15 min (worst 35) | `figures/step4_detection_<type>.txt`, `data/step4_detection_<type>_{sent,seen}.json` |
| attack | `... attack` | 30 to 40 min (worst 75) | `data/step4_attack_<ts>.json`, `data/step4_contain_<ts>.json`, `figures/step4_attack_{explorer,direct}.txt` |
| traffic | `TRAFFIC_MINUTES=60 ... traffic` | 60 min | progress lines only (the service runs every minute from setup on) |
| benign | `... benign` | 1 to 3 min | `figures/step4_benign_mix.txt`, `data/step4_benign_counts.json` |
| teardown | `... teardown` | 1 to 3 min | nothing; deletes everything setup created |
| check | `... check` | < 1 min | exit code 0 if nothing is left, 1 and a list otherwise |

`<type>` is one of `get_secret_value`, `assume_role`, `get_object`, `get_parameter`.

Cost for one full run (`figures/step4_cost_estimate.txt`): about **$0.01** if this is the account's
only trail, about **$0.23** if another trail already logs management events (CloudTrail then charges
$2 per 100,000 for our copy). Almost all of the rest is S3 requests, logs and the three secrets for a
few hours. Prices are from the AWS pricing pages, looked up 2026-11-21, with links in the code. Target:
well under $5.

## What each output means
- **`step4_detection_<type>.txt`**: how long a decoy read takes from the API call to the detector
  Lambda: calls seen out of 50, then p50, p95 and max in seconds. Before timing, one warm-up call per
  type is sent and waited for, so setup lag is not counted. Seen < 50 means some reads never reached
  EventBridge. Step 3 saw this for repeated writes to one resource (14/50). Here every call reads the
  same decoy, so a low count may be the same effect. It is a result, not a bug.
- **`step4_attack_<style>.txt`**: the timeline of one attack, measured from the first decoy touch:
  first jewel touch, detection, containment applied (by hand, after the attack script ends), then
  first refusal and full block after the deny, then the undo times. The direct style is expected to
  touch no decoy and go undetected.
- **`step4_benign_mix.txt`**: the service's real call mix by evidence-model type (read, write, list,
  assume_role, get_secret, decoy) beside the assumed P0. It also gives the mean evidence per benign
  call, Σ q ln(P1/P0). If that is positive, long benign sessions drift toward the threshold, and the
  e^-h false-alarm cap does not protect this service.

## Phase 1 gate (to compute in the notes after a run)
p95 detection of decoy reads (the worst type) + p95 full block. Go ≤ 60 s, Adjust 60 s to 10 min,
Stop > 10 min. Two attacks give only two full-block samples. Read them together with the five
Step 3 trials (p95 430 s).

## Tear down and verify
```bash
bash scripts/run_aws_experiment.sh teardown
bash scripts/run_aws_experiment.sh check     # must print "nothing left" and exit 0
```
Teardown removes: the 5 EventBridge rules, both Lambdas and their log groups, the trail, the 3
secrets (with ForceDeleteWithoutRecovery, so billing stops at once), the `/cbpoc-svc/` parameters,
every role under the IAM path `/cbpoc-svc/` with its policies (including any attacker entry role left
by an interrupted attack), and both buckets with their contents.

## If a run stops half way
1. Run `bash scripts/run_aws_experiment.sh teardown`, then `check`. Teardown is safe to run any number
   of times. Anything already gone is reported as `(NoSuchEntity)` or similar and skipped.
2. If check still lists a bucket: CloudTrail can deliver one last log file just after the trail is
   deleted. Wait two minutes and run teardown again.
3. If check lists a log group: a scheduled run was in flight when the function was deleted, and it
   recreated the group. Run teardown again.
4. If credentials expired mid-run, sign in again and do steps 1 to 3. The data files written so far
   stay valid. Each stage can be rerun on its own after `setup`.
5. If an attack stopped between `contain` and `uncontain`, the entry role still holds the deny.
   Teardown deletes the role, which removes the deny with it.

## What the offline tests checked, and what they could not
Checked under moto: setup creates everything it lists, all of it tagged and named `cbpoc-svc`;
check finds it; teardown removes all of it; a second setup does not fail; the probe, attacker,
contain/uncontain and benign-export code paths run end to end; the four decoy patterns match a
sample CloudTrail event for the decoy and not for the jewel or the service's own resource (using
moto's re-implementation of the matcher); the wrapper refuses unless `.run_mode` says `aws`.

Not checked, because moto cannot (those tests are marked as skipped with the reason):
- that CloudTrail events reach EventBridge at all, and the read-only opt-in
  (`ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`,
  <https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html>);
- that S3 GetObject data events from the trail reach EventBridge
  (<https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-log-s3-data-events.html>);
- that AssumeRole on the us-east-2 STS endpoint is logged in us-east-2
  (<https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html>);
- deny and undo timing (moto does not enforce IAM).

Not confirmed from the docs either:
- whether S3 read data events also need the read-only opt-in. The doc speaks only of management
  events, so the S3 rule uses the opt-in state anyway, to be safe;
- whether ListObjectsV2 by the service is logged under the object-ARN data selector. If it is not,
  the benign mix will under-count `list`;
- EventBridge's price for S3 data events on the default bus. It is costed at $1 per million as an
  upper guess; at ~700 events this is under $0.001.
