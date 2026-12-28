# Phase 2, step 1: follow role switches without source identity (laptop)

2026-12-17. Code: `src/cbpoc/hoplink.py`. Tests: `tests/test_hoplink.py` (11 pass).

## Why
Run 2 followed role switches ("hops") through `aws:SourceIdentity`. That key is opt-in: we
found no source saying Okta, Entra or IAM Identity Center set it by default. Without it, the breaker contains the stolen session only.

## The rule
CloudTrail's record of each AssumeRole names both ends (AWS docs, read 2026-12-17):
- caller: `userIdentity.principalId` = `<role id>:<session name>` (= `aws:userid` of the caller);
- new session: `responseElements.assumedRoleUser.assumedRoleId` (same form) and `.arn` (its role).
AWS keeps the full `responseElements` for AssumeRole, except the secret key, although the call is read-only.

So the hops form a tree. For a session S caught on a decoy:
1. contain S and every session reachable from it through hops already recorded;
2. any later hop whose caller is contained has its new session contained too ("chase").
Each session is denied by `aws:userid` on its own role, as now: siblings are untouched.
Late or out-of-order records are handled (a late link pulls in known descendants). Cycles are safe.

## Run 2 against this rule (count from `evidence/data/step4_auto_20261216-130712.json`)
The stolen session made 20 AssumeRole calls: 13 worked, 7 refused (no session made).
1 worked before the deny (−7.5 s), 12 after it (+0 s to +69 s), because STS honoured the deny only at
about 282 s. Under the rule: the 1 earlier hop is contained with the catch; each of the 12 later ones
is chased when its record arrives. **Inference, not measured:** each chased hop is blocked about
(record delay + ~7.5 s policy delay) after it is made. Run 2's records do not hold the AssumeRole
`responseElements`, so this is not a replay of real records.

## Not covered (stated)
- A hop whose record never reaches the breaker, or arrives late: that session works until it does.
- Credentials made another way (GetSessionToken, GetFederationToken, a long-term user key).
- Chasing writes one deny per hop session. AWS limits a role's inline policies to 10,240 characters in
  total; one statement is ~150, so ~60 sessions per role. Better: one policy per role with a list of
  `aws:userid` values.

## To measure on AWS (next run, after step 2)
1. Does EventBridge deliver AssumeRole with `responseElements`, and with what delay? (Needs the
   read-only management-events rule state, already used for decoy reads.)
2. Time from a chased hop to its block, over the trials.
3. Run with `SourceIdentity` off, to show the rule alone does the job.
