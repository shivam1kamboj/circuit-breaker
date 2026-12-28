# Circuit Breaker

**Proof of concept, tested on one personal AWS account. Not a product.**

When a stolen AWS session reads a decoy secret, Circuit Breaker blocks exactly that session, and the sessions it opened by switching roles. Colleagues using the same role keep working. One step undoes it.

[![Watch the demo, 3 minutes, narrated](video/demo.jpg)](https://shivam1kamboj.github.io/circuit-breaker/video/demo.mp4)

*[Demo video](https://shivam1kamboj.github.io/circuit-breaker/video/demo.mp4) (3 minutes, [subtitles](video/demo.srt)): an animation, a replay of a real AWS run, and the check of every number.*

## The problem

Stolen cloud credentials are real credentials, so their calls look normal. The usual response waits for a person. AWS's "revoke active sessions" then cuts off **every** session of the role, including the colleagues'.

## How it works

1. **Decoys** sit next to the real secrets. The normal service never reads them.
2. A decoy read travels CloudTrail → EventBridge → a small detector (Lambda).
3. The detector writes a deny for that one session id on its role. It also follows role switches: sessions the thief already opened, and any it opens later.
4. **Undo** is removing that deny.

There is also a list of sessions that are never blocked, and an "ask first" mode that blocks if nobody answers in time. Both are tested on a laptop only.

## Measured results

20 scripted attacks on real AWS (one account, one region, 17 and 18 December 2026). Seconds after the thief's first decoy read:

| | median | p95 | longest |
|---|---|---|---|
| Block written, no person involved | 6.3 | 9.2 | 10.9 |
| Stolen session blocked, Secrets Manager | 12.0 | 15.8 | 16.2 |
| Stolen session blocked, S3 | 11.2 | 14.7 | 15.0 |
| Session opened earlier by a role switch, blocked | 12.7 | 15.2 | 17.2 |
| Undo: first call works again (after removal) | 9.3 | 11.2 | 11.7 |
| Undo: fully restored (after removal) | 327.9 | 380.8 | 391.7 |

- **The colleague's session was never refused:** 0 of 19,812 checks.
- With the standard setting (18 of the 20 runs), the thief read no real secret after the block.
- The false-alarm limit of the scoring model is a proof (Ville's inequality), under a stated model of normal traffic.

**Check it yourself:** `python evidence/verify.py` recomputes 96 of 96 stated numbers from the raw records, with code separate from the code that produced them. The full list is in [evidence/README.md](evidence/README.md).

## What it does not stop, and what did not work

- **A thief who never touches a decoy.** We tested it: the breaker did nothing, and all 3 reads of real secrets worked ([trial](figures/step4_auto_direct.txt)).
- **Reads before the block lands.** The thief has about 10 to 17 seconds.
- **Slow services.** AWS takes 5 to 7 minutes to enforce a block on DynamoDB and Parameter Store ([measurements](notes/expG_service_clock.md)).
- **A faster undo.** We tried it. It let a thief who keeps renewing sessions back in, so we rejected it ([runs 5 and 6](notes/phase2_step4_undo.md)).
- **Slowing the thief down near the important secrets** ("depth friction"). It looked promising, then a review showed that depth was not what made it work ([note](notes/expH_depth_friction.md)).
- Other clouds: planned, not built. IAM user keys and IAM Identity Center roles: not covered.


## What this shows about how I work

| | Where to look |
|---|---|
| **Directing AI agents:** tickets, a quality gate, and a reviewer who never worked on the ticket | [HOW_IT_WAS_BUILT.md](HOW_IT_WAS_BUILT.md), [workflow video](https://shivam1kamboj.github.io/circuit-breaker/video/workflow.mp4) (3 minutes) |
| **End to end:** from a model on paper to a measured demo on AWS | [step 1](notes/step1_miss_probability.md) → [step 4](notes/step4_autocontain.md) → [20 trials](notes/phase2_step3_trials.md) |
| **Research practice from a physics PhD:** assumptions stated, controls run, corrections kept in the open | [a claim corrected by a control experiment](notes/expF_iam_on_s3_control.md), [proofs](notes/step2_evidence_and_race.md) |
| **Evidence anyone can recompute** | [evidence/](evidence/README.md) |

My role was to decide the problem, set up the workflow, and review the results and their interpretation. AI tools wrote much of the code.

The workflow has a name, **Triple Point**, and you can install it in your own project: [github.com/shivam1kamboj/triple-point](https://github.com/shivam1kamboj/triple-point).

## Run it on a laptop

Needs Python 3.11 or newer. No AWS account, no cost.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt -e .
python evidence/verify.py
pytest
```

The tests run the AWS code against a local fake of AWS. To run it on a real sandbox account, read [docs/runbook_step4_service.md](docs/runbook_step4_service.md) first: it creates real resources and costs a few cents.

## What is here

`src/` the models · `aws/` the breaker and the AWS experiments · `data/` raw records of every run · `evidence/` the check · `notes/` method and results of each step · `figures/` · `tests/` · `workflow/` how the work was organised. Names like T-004 are work tickets.

In the raw records, the AWS account number, role IDs, key IDs and home-folder paths are replaced by stand-ins. Nothing else was changed.

## License

Source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Free for study and noncommercial use. For commercial use, contact me through my GitHub profile, [shivam1kamboj](https://github.com/shivam1kamboj).

Copyright (c) 2026 Shivam Kamboj
