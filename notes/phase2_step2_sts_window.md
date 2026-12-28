# Phase 2, step 2: close the role-switch window (code, laptop)

2026-12-17. Code: `aws/step4_service.py` (detector and setup). Tests: `tests/test_step4_hops.py` (5 new),
existing detector tests updated; full suite 125 passed, 4 skipped. Run on AWS the same
day: see "AWS run 3" below.

## The two holes
1. **Role-switch window.** Run 2: the stolen session kept opening new sessions (AssumeRole) until about
   290 s after the first decoy read, because STS honoured the deny late (~282 s after the deny, one trial).
2. **Resource-policy hole.** AWS says: "If there's a resource-based policy that allows the
   principal access, you must also add an explicit deny for that resource."
   **Resolved from the docs, no code needed.** AWS's evaluation rule: "An explicit deny in either of these
   policies overrides the allow" (identity-based vs resource-based, same account;
   https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html, read
   2026-12-17). Our block is an *explicit* deny in the role's own policy, so a resource policy that allows
   the session cannot override it. The AWS warning is about removing permissions (an implicit deny), not
   about an explicit deny. Not measured on AWS.

## What the detector now does (on top of run 2)
- **Hop table** (DynamoDB `cbpoc-svc-hops`, on demand): a new EventBridge rule `cbpoc-svc-watch-hops` sends
  every AssumeRole by a role session to the detector, marked `kind=hop`. Each is recorded
  (caller → new session), in observe mode too.
- **Catch:** the caught session, plus every session reachable through recorded hops, gets a one-session
  deny (`aws:userid`) on its own role. Works with no source identity (`notes/phase2_step1_hoplink.md`).
- **Chase:** a hop whose caller is already contained → the new session is denied at once.
- **Trust-policy deny:** every role in scope (never the detector's own) gets one Deny in its trust policy
  for `sts:AssumeRole` / `SetSourceIdentity` / `TagSession` when the caller's `aws:userid` is contained.
  Aim: refuse new hops at the target, if STS honours trust-policy changes sooner than the 282 s it took
  for the caller's own deny. **Unknown:** AWS documents no time for trust-policy changes; the AWS run
  measures it. If it is as slow, the chase still contains each new session.
- **Undo** (`release`) also removes the trust-policy denies and the "contained" marks.
- `attack-auto --no-source-identity`: sessions carry no source identity, so only the new rule can follow
  hops. Each run now saves the detector's hop records (`hops`) for timing.

## Limits (stated)
- Trust policies are limited to 2,048 characters by default; one id is ~45, so ~35 contained sessions.
  Past that, the trust deny is skipped (logged) and the chase alone works.
- One inline deny per hop session: ~60 per role (10,240-character limit).
- Several detector runs may write a trust policy at once; each rewrites it from the table and checks
  again (up to 3 times). A missed id there is still covered by the chase.
- Hops recorded only if their AssumeRole record reaches EventBridge (read-only management events,
  same opt-in as the decoy reads).

## Plan for the AWS run (done: run 3, below)
`setup` → `arm` → `attack-auto --no-source-identity` → `release` → `teardown` → `check`.
Measure: (a) the pre-attack hop session blocked with no source identity; (b) time from each later hop to
its block (chase); (c) when STS starts refusing new hops (trust deny) vs run 2's ~290 s; (d) sibling and
sibling's hop never refused; (e) undo time. Cost: about $0.25 (script estimate; DynamoDB adds cents).

## AWS run 3 (2026-12-17, one trial, `NO_SOURCE_IDENTITY=1 ... demo`): PASS
Data: `data/step4_auto_20261217-142816.json`, `data/step4_demo_20261217-141702.log`,
`figures/step4_auto_explorer.txt`. Teardown clean (`check`: nothing left). Times after the first decoy read.
- **No source identity anywhere**, and the stolen session's earlier role hop (opened ~12 s before the
  decoy read) was still contained with it: detector "+1 hop sessions", hop blocked on Secrets Manager at
  12.8 s. This is the step 1 rule working on AWS.
- Deny written 5.4 s; stolen session blocked on Secrets Manager 9.7 s, S3 11.1 s.
- Sibling and sibling's hop: 215 checks each on every service, **0 refused**.
- **Chase (n = 2, corrected 2026-12-18):** two new hop sessions were chased; the deny was written 4.2 and 4.9 s
  after the AssumeRole event time (event times have 1 s resolution). The earlier "181 records, median 4.7 s, max
  6.3 s" was wrong: 179 of them were "chased 0", the monitor's own probe session, already contained, nothing
  written. Over the later trials (19 with a chase) the per-trial median is 4.5 to 7.3 s and the longest 8.9 s
  (`figures/phase2_trials.txt`). One fresh attacker hop: opened at 8.1 s, one
  read worked at 9.5 s, the next read at 13.1 s refused. Every read through a hop session after 9.5 s was
  refused (4 of 4).
- **Jewel secret reads that worked: 3**, all before 9.6 s (2 by the stolen session at 2.2 and 3.3 s, 1 by
  the fresh hop at 9.5 s); none after. (The old summary said 8: it counted 5 switches onto the jewel role
  as reads. Label fixed in `aws/step4_service.py`; run 3 re-summarised.)
- **The trust-policy deny did NOT close the STS window.** Written at 5.4 s; the stolen session could still
  open new sessions until 287.6 s (run 2, without it: ~290 s). One trial: STS honours a trust-policy deny
  no sooner than the caller's own deny. What closes the window in practice is the chase: new sessions
  open, but the deny for each was written within 5 s of opening (n = 2).
- Undo: first allowed 10.0 s, fully restored 343.3 s (run 2: 126 s). One trial each; the spread is
  unknown. Now also rewrites trust policies.

What this supports (one trial, n = 1): the block follows role switches with no source identity;
the deny for a session opened by a contained session is written 4 to 5 s after it opens (2 chases); the sibling is untouched.
What we cannot: that the attacker cannot open new sessions for ~5 min (it can; they are just useless
after a few seconds).
