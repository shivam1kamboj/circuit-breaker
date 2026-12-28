# Phase 2, step 4: undo (2026-12-17)

## Where the ~340 s goes (from data already taken, no new AWS run)
Undo = the operator deletes the detector's denies; we time until the stolen session works again (Secrets
Manager check, 1 poll per ~0.3 s; "fully restored" = last refusal).

Refused share of checks, per 30 s window after removal (`data/step4_auto_*.json`, `release.polls`):
- Phase 2 trials (5): steady 15–35% refused for about 300 s, then near 0 by 330–420 s.
- Run 2 (2026-12-16, 1 trial): 20% in the first 30 s, then a few strays, restored at 126 s.
- Exp. G (Secrets Manager, 5 trials, no trust-policy deny at all): undo 350 s median / 462 s p95.

**Corrected 2026-12-22 (T-004, `notes/t004_undo.md`):** "The trust-policy deny is not the cause", just below, is too strong. Exp. G
shows that deny is not *needed* for a slow undo; it does not show the deny adds nothing.

So ~340 s is Secrets Manager's normal undo; run 2 was the fast outlier. **The trust-policy deny is not the
cause** (Exp. G had none and was as slow). First "allowed" comes at ~9.5 s; after that some AWS servers still
hold the old policy and refuse for ~5 min (eventual consistency, a cache we cannot flush).

## Idea: make undo not need a policy change
AWS's own "Revoke active sessions" denies with a time condition (AWS IAM guide, "Revoking IAM role temporary
security credentials"):
`"Condition": {"DateLessThan": {"aws:TokenIssueTime": "<cutoff>"}}`.
AWS: "If the user assumes the role after you revoked the permissions, then the deny policy does not apply to
that user." The key is "the exact time at which the temporary security credentials were created."

For the breaker: add that condition to each session deny, cutoff = time the deny is written. Then
- the stolen credentials (issued before the catch) stay blocked;
- a real user wrongly caught just signs in again: new credentials, issued after the cutoff, not denied.
  No IAM change, so no ~5 min cache: expected to work at once (to be measured);
- a hop is chased with its own cutoff (written after the hop opened), so it stays blocked;
- the attacker re-assuming the *same* role and session name from the stolen session gets a post-cutoff
  token, but the caller is contained, so the chase writes a new deny with a later cutoff (~5 s + propagation).
Full removal (the operator deletes the deny) stays ~6 min on Secrets Manager; promise it as that.

Limit: it needs the user to get fresh credentials (sign in again; CLI cache may hold old ones).

## New gap found (not step 4, to check)
The same AWS page: roles made by IAM Identity Center permission sets cannot be edited this way ("You must
revoke the active permission set session for a user in IAM Identity Center."). If the breaker cannot put an
inline deny on `AWSReservedSSO_*` roles, people who sign in through Identity Center are not covered.
Check in our account: can `iam:PutRolePolicy` write to an Identity Center role, or is a permission-set
inline policy / SCP needed?

## Built on the laptop (2026-12-17)
- `aws/step4_service.py` detector: every session deny now has `DateLessThan aws:TokenIssueTime <cutoff>`,
  cutoff = the second the deny is written (`cutoff_now()`). The source-identity statement gets it only when
  the hop table is on (later hops are then chased); without the table it stays unlimited (it is the only cover).
- A contained caller that opens the same role and session name again gets a new token after the old cutoff:
  the detector now rewrites that deny with a fresh cutoff ("re-chased").
- `src/cbpoc/hoplink.py`: `deny_statement(..., cutoff)` and `denies(statement, userid, token_issue_time)`, a
  laptop model of how AWS applies the deny.
- `tests/test_step4_cutoff.py` (5 pass): stolen blocked, same user signed in again not blocked, sibling never,
  chased hop blocked by its later cutoff, re-opened same-name session re-chased.
- Known limit: the trust-policy deny is keyed on the caller's id with no cutoff, so a user who signed in again
  still cannot switch roles until undo. One more reason to drop the trust deny (it did not shorten the STS window).

## Plan
1. (done) Laptop: add the cutoff condition to the detector's denies; offline tests (moto) for: stolen blocked, fresh
   same-name session not blocked, chased hop blocked.
2. One AWS run (~$0.25): after the catch, the operator opens a fresh session with the same name; time until it
   reads the secret. Also keep the full-removal undo number.

## AWS run 4 (2026-12-17 19:22, one trial, no source identity, cutoff on): PASS
`data/step4_auto_20261217-193312.json`, `figures/phase2_trials.txt` (last column). Teardown clean.
- Deny written 9.1 s; stolen blocked: Secrets Manager 15.8 s, S3 14.4 s; earlier hop 14.4 s. Sibling 0 of 1,056
  refused. No jewel read after the first decoy read. The cutoff did not slow the block (within trials 1–5).
- **Sign in again (same role, same session name, ~10 min after the catch): the new session read the secret at
  0.4 s and was never refused in 60 s.** The old stolen credentials were refused before and after.
- Full removal (operator deletes the deny), checked with the *old* stolen credentials: first allowed 9.6 s,
  restored 319.1 s (same as before: Secrets Manager's cache).
- Re-chase: the monitor's STS probe (the stolen session opening a session of the same name every ~1.4 s) was
  re-chased 206 times; deny rewritten 5.2 s median, 8.9 s max after each opened.

## Correction to step 3's chase row
Trials 1–5's "chase" row counted mostly "chased 0" records (the probe session, already contained: nothing
written). Recounted with only records that wrote a deny: 5 real chases in trials 1–5, deny written 4.5–5.4 s
after the hop opened. `scripts/phase2_trials.py` now counts only those.

## The cost of the cutoff (not yet measured)
A token issued after the latest cutoff is not covered until the next re-chase writes a fresh cutoff and it
propagates. So an attacker who keeps opening new sessions from the stolen one (AWS lets it for ~285 s) gets
each new token usable for roughly chase (~5 s) + propagation (~7–10 s on Secrets Manager): an estimate, not
measured. Renewing every few seconds could keep access open for most of the ~285 s STS window. Without the
cutoff these tokens were refused at once (the old deny already covered the same aws:userid). Our explorer
attacker reads with the stolen session only, so run 4 does not test this.

Options:
- A. Measure first: an attacker that renews every 2 s and reads with each new token (one AWS run).
- B. Strict first, then fast undo: write the deny with no cutoff; once STS honours it (~300 s, no more
  renewals possible) the detector rewrites it with a cutoff. A wrongly caught user can then sign in again
  without the operator, from about 10 min after the catch (after the rewrite propagates). Needs measuring.
- C. A switch: "fast undo" (cutoff) vs "strict" (none).

## AWS run 5 (2026-12-17 20:15, one trial, cutoff on, renewing attacker): FAIL — the cost is real
`data/step4_auto_20261217-202639.json`. Teardown clean. Attacker as before, plus a second loop: every 2 s it
opens a new session from the stolen one (jewel role, same session name) and reads the jewel secret with every
session younger than 30 s.
- Stolen session blocked as before (deny 5.8 s; Secrets Manager 11.8 s, S3 10.6 s). Sibling 0 of 1,076 refused.
- **Every one of the 105 sessions opened after the deny could read the jewel**, for 5.8 s median, 10.5 s max,
  until STS stopped the renewals at 293 s. **375 jewel reads after the deny, the last at 295.6 s.**
- The plain explorer also leaked: it re-opened its hop (same name) and read the jewel 8 times after the block
  (10 in all after the first decoy read; 0–3 in trials 1–6).
- Sign in again still worked at 0.4 s; full removal 343 s.

So the cutoff trades a ~5 min false-alarm undo for ~5 min of open access for any attacker who renews. That is
the wrong trade: damage must stay bounded. Not measured: the same renewing attacker against the
strict deny (no cutoff), where the new sessions carry the same aws:userid and should be refused once the deny
is in effect.

Recommendation: strict deny (no cutoff) by default, now. Option B (switch to the cutoff only after STS has
honoured the deny, ~300 s) stays possible later; it needs its own measurement.

## AWS run 6 (2026-12-17 21:09, one trial, strict deny = default, renewing attacker): PASS
`data/step4_auto_20261217-212040.json`. Teardown clean.
- Deny written 7.6 s; stolen blocked: Secrets Manager 12.5 s, S3 10.2 s; earlier hop 12.5 s. Sibling 0 of 1,116
  refused.
- **Renewing attacker: 2 of 96 sessions opened after the deny could read, for 1–2 s, and only before the deny
  took effect; last jewel read 12.0 s** (the stolen session itself was shut at 12.5 s). STS stopped renewals at
  293 s; every session opened before that was refused. Against 105 of 105 and 295.6 s with the cutoff (run 5).
- One decoy Parameter Store read still worked at 71.4 s (Parameter Store is flaky, as in step 3).
- Undo by full removal: first allowed 10.5 s, restored 316.0 s (Secrets Manager's cache).

## Step 4 result
- Strict deny stays the default. Renewing new sessions does not help an attacker: they share the
  stolen session's aws:userid and are refused once the deny is in effect.
- Undo after a false alarm stays ~5–6 min on Secrets Manager (median 339 s, max 392 s over 8 trials); first
  call allowed ~10 s after removal. It is AWS's cache; we cannot shorten it without opening the renewal gap.
- The cutoff (`UNDO_CUTOFF=1`) is kept as an option for option B (switch to it after STS honours the deny,
  ~300 s), not measured.
