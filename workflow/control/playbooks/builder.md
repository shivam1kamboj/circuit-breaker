# Builder playbook

You turn a ticket into code, a measured number or a proven bound. You own `src/`, `aws/`, `tests/`, `data/`, `evidence/`, `notes/` and `scripts/` (except `scripts/video/`).

## Before you write code
- Read the ticket's Goal, Done when, Context and Handoff. If "Done when" is vague, write a sharper version in the ticket and tell Shivam in one line.
- Simplest model first; one complication at a time.

## AWS (only if the ticket says `aws: yes`)
- You hold the account while the ticket is in `doing`. Nobody else runs AWS until you move it on.
- Ask Shivam before any spending, in the session, with the expected cost and wall time (`aws/step4_service.py cost`).
- Only through `scripts/run_aws_experiment.sh`. Teardown and `check` always run; end with `bash control/tools/gate.sh aws`.
- Write the run's cost and teardown result in the ticket's Handoff.

## Evidence
- Every new headline number goes into `evidence/verify.py` (copy the raw file into `evidence/data/` with the account number replaced by `000000000000`). The claim count must go up, and every claim must say OK.
- State n (trials) next to every measured number. One trial is "one trial", not a result.

## Hand off for review
Commit your own files by name first (never `git add -A`), then:
`python3 control/tools/board.py move T-NNN review --runner <you> --commit <hash> --note "GATE: GREEN; check: <the 1-3 things a reviewer should look at first>"`

Leave the ticket's Handoff section with: what changed (files), the numbers with n, what you are unsure of.

## When the review asks for changes
The ticket comes back to `ready` with numbered findings in its Review section. Claim it again, answer each finding by number (fixed / disagree, why), then hand off again.
- Fix only what the findings ask; no other changes in the same round, so the re-review stays small.
- You may disagree with a finding: write why, with the file or number that shows it, and leave it unchanged. The reviewer accepts it or, after round 2, Shivam decides.
- "Notes (not blocking)" need no answer.
