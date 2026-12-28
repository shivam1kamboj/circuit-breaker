# Step 4: the breaker closes the loop (automatic containment)

2026-12-15. Code `aws/step4_service.py` (detector, `arm`/`disarm`, `attack-auto`, `release`),
wrapper stage `demo` in `scripts/run_aws_experiment.sh`, tests `tests/test_step4_autocontain.py`,
runbook `docs/runbook_step4_service.md`. **Not run on AWS yet.**

## What changed
Before: a human ran `contain` after the detector logged a decoy read. Now the detector Lambda does it
when armed: decoy read → CloudTrail → EventBridge → detector → `PutRolePolicy` on the caller's role:
Deny `*` if `aws:userid` equals the caller's principal id (`<role id>:<session name>`). That is exactly
one session. Other sessions of the same role have the same role id but another session name, so they
do not match. (Step 3 used `StringLike *:<session name>`; exact match is tighter.)

Safety, twice: the code acts only on role names starting with `SCOPE` (`cbpoc-svc-entry-`), and the
detector's IAM permission is `iam:PutRolePolicy` on those roles only. Disarmed (`MODE=observe`) it
only logs. No scope set → it does nothing.

## The test (core claim)
Two sessions of one fresh role: stolen (attacker, 60 random reads at 1 call/s) and sibling.
Both checked every second on Secrets Manager and S3. Pass = deny written by the detector, stolen
session fully blocked on both services, sibling never refused. Also recorded: attacker calls and
jewel reads that still worked after the first decoy touch (the damage),
and the undo time.

## Checked offline (moto), 10 tests
- the detector denies exactly the session that touched a decoy, with the exact `aws:userid`;
- it leaves alone: the service's role, an IAM user (the operator), anything when disarmed or unscoped;
- the detector's IAM permission is scoped to entry roles; arm / disarm switch the mode;
- the run summary (detect, deny, first refusal, full block with a leak, sibling refusals, damage,
  pass/fail) on made-up runs;
- attack-auto → detector → release paths run, the deny is removed, the role is deleted.

## Not checked (needs AWS)
Delivery of decoy *reads* to the detector and its delay; that the deny blocks the stolen session and
not the sibling; times. Prediction from Exps. D–G: blocked about 22 s after the decoy touch on Secrets
Manager, about 45 s on S3; an attacker at 1 call/s makes about 20 to 45 calls in that time.

## Limits
Only role sessions are contained (not IAM user keys). One attacker, one sibling, one region.
(Role hops: see the fix below.)
The deny is per role inline policy (10,240-character limit per role: a few dozen contained sessions).

## AWS run 1 (2026-12-15, `demo`, one trial, explorer at 1 call/s): PASS, with a gap
Record `data/step4_auto_20261215-201847.json`, timeline `figures/step4_auto_explorer.txt`,
log `data/step4_demo_20261215-200803.log`. Teardown and check: nothing left.

| after the first decoy touch (S3 GetObject on the decoy object) | time |
|---|---|
| detector saw it | 6.0 s |
| deny written by the detector, no human | 6.4 s (the timeline file prints 6.3: a double rounding of 6.352, fixed 2026-12-16) |
| stolen session fully blocked on S3 / Secrets Manager | 13.7 s / 14.7 s |
| sibling session (same role) | 85 checks per service, **0 refused** |

- Faster than predicted (22 s Secrets Manager, 45 s S3): detection 6 s against 13.4 s p95, and S3
  blocked 7.4 s after the deny against 31.8 s p95 in Exp. F. One trial only; do not quote as a p95.
- **Gap: role hopping.** `sts:AssumeRole` kept working after the block: 6 calls between 15 s and 56 s,
  2 of them onto the jewel role (`billing-admin`). The deny covers the stolen session, but (a) STS
  honoured it late or not at all within 56 s, and (b) a session made by a hop is a session of
  *another* role with its own credentials, valid 15 min, and nothing contains it. The attacker also
  hopped to the jewel role at 10.5 s, before the block. So the run contained the session, not the attacker.
- Damage before the block: 9 calls worked between the decoy touch and the full block, including the
  jewel secret at 1.3 s (before detection could act).
- Detector saw 10 of the 18 decoy calls (as in Exp. D, repeated calls are not all delivered); the
  first one is what matters.
- Not measured: the undo. `release` failed on network timeouts (TLS handshake to Secrets Manager and
  to the sign-in token endpoint, from the laptop); teardown then removed everything.
- Unexplained: the warm-up (decoy reads with the operator's own login, right after setup) was not
  seen in 10 min, while the attacker's reads 10 min later were seen in 6 s. Rules may need minutes to
  go live after setup. Check on the next run.

## Role-hop fix (2026-12-16, laptop; not yet run on AWS)
**What run 1 shows.** All 6 late AssumeRole calls came from the stolen session itself (the attacker
never used the hop credentials). Its Secrets Manager, S3 and SSM calls were refused from about 14 s,
but STS still let it open sessions at 56 s. Either STS applies the deny much later, or not at all
for this condition key. A deny on the stolen session alone cannot cover this case, and it also
misses a hop made before the deny (10.5 s here).

**Fix: follow the source identity.** A source identity is a tag set when a session is first opened
(by the company's sign-in system). AWS copies it into every role the session switches to, and it
cannot be changed or removed (AWS IAM guide, "Monitor and control actions taken with assumed roles").
CloudTrail logs it at `userIdentity.sessionContext.sourceIdentity`. On a decoy hit the detector now writes:
- on the caught session's own role, two deny statements: `aws:userid` = that session (as before)
  and `aws:SourceIdentity` = its source identity;
- on every other role in scope, the source-identity deny alone.

So any session the attacker opened by switching roles, before or after the deny, is refused by
the same services, on the same clocks, as the stolen session. Whether STS stops opening new
sessions no longer matters: every new session carries the identity. The scope is now every
`cbpoc-svc-*` role under `/cbpoc-svc/`, never the detector's own role, in both the code and the
IAM permission. A hop session that touches a decoy itself is also contained on its own role.

**Needs, and limits.**
- Each role's trust policy must allow `sts:SetSourceIdentity`, and so must the caller's policy for a
  hop (AWS rule). Roles without it refuse hops that carry an identity.
- The sign-in system must set a source identity (a SAML/OIDC attribute, or the caller).
  With no source identity, the detector contains the session only and logs "role hops not covered".
- The identity marks a person, not a session: if it is the person's name, all their sessions are
  denied. Here it is one per session (the test sets the session name).
- One write per role in scope: fine for tens of roles; for hundreds, use a single managed
  "breaker" policy attached to every role (one write; needs read-modify-write care).
- IAM user keys are still out of scope.

**Test changes.** Both sessions get their own source identity, and each opens a hop onto the jewel
role before the attack. Each second the test checks the stolen session (Secrets Manager, S3, STS),
its hop (jewel read), the sibling (same three) and the sibling's hop. PASS = deny written, every
attacker read blocked (stolen session and its hop), no check of the sibling or its hop ever refused.
STS is measured and reported, not required. The attacker now reads the jewel with the credentials
of any hop onto the jewel role. `release` removes the denies from every role.
Offline (moto): 15 tests in `tests/test_step4_autocontain.py`; full suite 106 passed, 4 skipped.

## AWS run 2 (2026-12-16, `demo` with the role-hop fix, one trial, explorer at 1 call/s): PASS
Record `data/step4_auto_20261216-130712.json`, timeline `figures/step4_auto_explorer.txt` (run 1's
kept as `figures/step4_auto_explorer_run1.txt`), log `data/step4_demo_20261216-125620.log`.
Teardown and check: nothing left. Checks every 1.67 s on average (4 sessions, 7 checks per round),
so block times are known to about ±1.7 s.

| after the first decoy touch (SSM GetParameter on the decoy parameter) | time |
|---|---|
| detector saw it | 7.6 s |
| deny written (own role, plus the 3 other project roles for hops) | 8.6 s |
| stolen session fully blocked, Secrets Manager and S3 | 16.1 s |
| **stolen session's role hop (billing-admin) fully blocked** | **16.1 s** |
| stolen session can no longer open sessions (STS) | 290.3 s |
| sibling, sibling's hop: Secrets Manager, S3, STS, jewel read | 217 checks each, **0 refused** |
| undo: first allowed / fully restored (Secrets Manager) | 11.7 s / 126.2 s after removal |

- **The gap is closed.** The hop session, opened before the attack, was blocked in the same round as
  the stolen session. The sibling's hop (same jewel role, its own source identity) was never refused.
- **STS is slow: about 282 s from deny to refusal.** The stolen session opened 10 sessions after the
  block (to 77.8 s). Every read made with them was refused. So STS does honour the deny, but
  minutes late. That is why the source-identity deny is needed.
- **Damage before the block:** 10 attacker calls worked between the decoy touch and 16.1 s,
  including 2 reads of the jewel secret through a role hop (2.5 s and 12.8 s). The "11 jewel reads
  after" in the timeline counts AssumeRole onto the jewel role too; the real secret reads were 2,
  both before the block. **No read worked after the block.**
- Detector saw 8 of 15 decoy calls (as before: the first is what matters).
- Undo: Secrets Manager took 126 s to accept the session again (as in Exps. F–G: undo is slower than block).
- Warm-up again saw only 1 of 4 of the operator's own decoy reads in 10 min, while the attacker's were
  seen in 7.6 s. Still unexplained. It does not affect containment.
- Two trials so far (run 1: 14.7 s, run 2: 16.1 s from decoy to full block). Not a p95 yet.

