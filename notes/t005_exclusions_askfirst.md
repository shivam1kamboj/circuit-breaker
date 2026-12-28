# T-005: exclusion list and ask-first mode

2026-12-20. Laptop only (moto), **not run on AWS**. Code: `src/cbpoc/exclusions.py`, `src/cbpoc/askfirst.py`,
the same rules in the detector Lambda (`aws/step4_service.py`, `DETECTOR_CODE`), tests
`tests/test_exclusions_askfirst.py` (39 tests).

## Answer first
- **Damage bound with ask-first:** at most **v · (D + N)** attacker calls per service after the first decoy
  touch, against v · D without it. D = measured delay from the decoy touch to the block taking effect;
  N = the ask-first wait. The wait is paid in full whenever nobody answers.
- **False lockouts with ask-first:** at most **S · e^(−h) · q(N)** per month, with q(N) ≤ 1 the chance that
  nobody says no within N s after a false catch. So ask-first never makes the proven false-lockout bound
  worse; how much better is an assumption until it is measured.
- **The exclusion list removes its sessions from both bounds.** An excluded session is never blocked and
  its role hops are not followed. That is a stated hole, not a bug.

## 1. The exclusion list
Setting `NEVER_BLOCK` (laptop: `arm --never-block "role:…,session:…,principal:…"`), each entry a glob:

| kind | protects | what the breaker skips |
|---|---|---|
| `role:<glob>` | every session of a matching role | any write on that role: session deny, source-identity hop deny, trust-policy deny |
| `session:<glob>` | sessions with a matching name, on any role | the session deny; hop chase stops there |
| `principal:<glob>` | a session whose aws:userid, ARN or source identity matches | the same |

Refused when you run `arm` (a typo must not silently protect or silently block): unknown kind, empty pattern,
a pattern that is only wildcards (that is `disarm`). The Lambda refuses the same entries and fails the run.

**What it costs (the hole).** Let E be the set of excluded sessions. The guarantees hold for sessions outside E
that the breaker reaches without passing through E:
- an attacker who holds an excluded session, or can open one, is not contained;
- `stolen → (excluded session) → C`: C is not blocked by the chase, because the chase stops at E.
  It is blocked only if C touches a decoy itself. Chosen on purpose, so "never blocked" also means
  "the breaker does not act on what it does": simple and predictable. Tested: `test_hop_chase_stops_at_an_excluded_session`.
- with a source identity: the hop deny is not written on excluded roles, so a hop into an excluded role stays
  open (tested: `test_excluded_role_is_never_written_on`).

So the list should hold break-glass roles and named people. Keep it short, and keep decoys away from excluded
roles (a decoy there can never trigger a block).

## 2. Ask-first: the rule
Mode `ask` with wait N (`arm --ask N`). At catch time t_a the breaker writes the question
`A#<session id>` to the hop table and alerts (log line, plus SNS if `ALERT_TOPIC` is set). A person answers
with `answer <session id> no|yes`. The breaker reads the answer every p seconds (p = `ASK_POLL`, default 1) and
**once more, with a strongly consistent read, immediately before it writes the deny**. Hence, exactly:

- released ⇔ "no" was written at or before the final read (t_a + N), and before any "yes" that was already read;
- otherwise the deny is written at t_w = min(t_a + N, first read at or after t_yes) ≤ t_a + N.

"Yes" only brings the block forward. Silence costs exactly N. A "no" is remembered for that session id
(later catches of the same session are skipped); its hop sessions are separate ids and are not covered by it.
`src/cbpoc/askfirst.decide` is this rule. The Lambda is checked against it on six answer patterns
(`test_detector_matches_the_pure_rule`).

Limits of the design: N ≤ 840 s (the wait runs inside one Lambda run, 900 s maximum, with 60 s left for the block).
Longer waits need a scheduler (not built). If the waiting run dies, the next catch of the same session more than
60 s past due blocks at once ("overdue"); with no next catch, that session stays unblocked: a gap
(tested: `test_ask_second_catch_while_pending_and_overdue`).

## 3. The damage bound with N
Contain mode (Step 2): the attacker makes τ calls before the score crosses h, then the block takes D
seconds to take effect, so at most v · D calls get through after detection (per service, at speed v).

Ask-first inserts the wait between the catch and the deny write. Every later step (write, propagation) is
unchanged, so the delay from catch to effect becomes D + N_eff, with N_eff = t_w − t_a ≤ N. Hence

  calls after the first decoy touch ≤ v · (D + N_eff) ≤ **v · (D + N)**,

and the race condition "contained before the jewel" becomes τ + v (D + N) < n_obj, i.e. the fastest attacker
still stopped before the jewel is

  v_max(N) = (n_obj − τ) / (D + N).

**Example (arithmetic on numbers already in `evidence/`, no new measurement):** D = 15.8 s (Secrets Manager,
full block, p95 of 20 AWS trials), attacker at 1 call/s. Contain mode: ≤ 15.8 calls. Ask-first with N = 60 s:
≤ 75.8 calls. At 10 calls/s, N = 60 s adds 600 calls. With n_obj − τ = 30 calls, v_max falls from
1.9 calls/s to 0.40 calls/s. **Ask-first trades containment speed for human judgment, linearly in N.**
Using a p95 for D makes the result a p95 statement, not a worst case.

Hop sessions: the chase runs when the deny is written, so a role hop made during the wait is recorded and
contained with the session (`test_ask_mode_records_and_chases_hops`). The attacker simply has N more seconds
to make hops and reads.

## 4. What ask-first does to the false-lockout bound
Contain mode, proven (Ville's inequality, under the benign model P0): each benign session crosses the
threshold h with probability ≤ e^(−h), so expected false lockouts per month ≤ S e^(−h).

Ask-first: a false catch becomes a lockout only if nobody says no in time. With
q(N) = P(no "no" by the final read | false catch), and the answer independent of the score path,

  E[false lockouts] ≤ S · e^(−h) · q(N) ≤ S · e^(−h).

- q(N) ≤ 1 always, so the proven bound stands with no new assumption. Anything below 1 needs a number:
  q depends on who is on call and on N, and is **not measured**. Nights and weekends with nobody on call
  mean q ≈ 1 then.
- A "no" given to a real attacker (a mistake, or social engineering) is a miss that contain mode would not
  have had: P(miss) grows by P(false catch is not false, and someone says no). Not measured either.
- Lockout length is unchanged once it happens (the undo time).

## What is not checked (needs AWS)
Alert delivery (SNS topic and subscription are not created by `setup`, and `sns:Publish` is not in the
detector's IAM permission yet: the alert is best effort and falls back to the log line); a real Lambda waiting
N s; that the block's effect is still D after the wait. One AWS run would measure N_eff and D in ask mode.
