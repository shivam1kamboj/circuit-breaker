---
id: T-002
title: Phase 2 step 2: close the STS window; AWS run 3
status: done
hat: builder
priority: 2
owner: -
built_by: claude
reviewer: antigravity
commit: 2cd0ea2
aws: yes
depends: -
updated: 2026-12-18
---

## Goal
Phase 2, step 2: close the STS window and the resource-policy hole; prove it with one AWS run.

## Done when
- [x] Hop table, chase and trust-policy deny in the detector; `attack-auto --no-source-identity` (`tests/test_step4_hops.py`, `notes/phase2_step2_sts_window.md`).
- [x] Resource-policy hole: not a hole for an explicit deny (AWS evaluation rule quoted in the note).
- [x] AWS run 3 (one trial, no source identity): PASS. Earlier hop contained; new hops chased, deny written about 5 s after each opens; sibling 0 of 215 refused; 3 jewel reads before 9.6 s, none after.
- [x] Run 3's claims added to `evidence/verify.py` (all OK).
- [x] Committed to `main`; teardown and check output in the run log.

## Context
- Raw data: `data/step4_auto_20261217-142816.json` (run 3, by file time).
- Two findings to keep in view: the trust-policy deny did not shorten the STS window (287.6 s); undo was 343 s against 126 s in run 2 (n = 1 each).

## Handoff
2026-12-18, claude. Both review findings fixed in `notes/phase2_step2_sts_window.md`; nothing else changed, no AWS used.
1. Chase line: now n = 2, delays 4.2 and 4.9 s (recomputed from the raw JSON: 4.21 and 4.87). The "~5–6 s" in the last two paragraphs came from the same miscount and is fixed too.
2. "Not run on AWS yet" replaced by a pointer to run 3; the window now reads "about 290 s after the first decoy read (~282 s after the deny)" (recomputed: 290.30 and 281.69). The "AWS run to do" heading now says it is done.
- Last two "Done when" boxes ticked: run 3 is in `evidence/verify.py` (part A2, trial 1 of 20); teardown and `check: nothing left` are in `data/step4_demo_20261217-141702.log`.

## Review
**CHANGES REQUESTED** (2026-12-17, `antigravity`, auditing commit `45ce1b4`).

Code, tests (`tests/test_step4_hops.py`: 5/5 pass), AWS run 3 (`data/step4_auto_20261217-142816.json`), and AWS teardown/check (`data/step4_demo_20261217-141702.log`: `check: nothing left`) all look solid, and Run 3's claims are now verified in `evidence/verify.py` (added in `7fbc8b4`; `gate.sh --commit 06a61ca` is GREEN, 68/68 claims). However, recomputing Run 3 from the raw JSON turned up two issues in `notes/phase2_step2_sts_window.md`:

1. **Chase count and timing include 179 `chased 0` records (`notes/phase2_step2_sts_window.md`, line 57).**
   - *What:* Line 57 says `"Chase: 181 hop records from contained sessions; deny written 4.7 s (median) after the AssumeRole event time, max 6.3 s"`.
   - *Recomputed from `data/step4_auto_20261217-142816.json` (`hops`):* Of those 181 records starting with `"chased "`, **179** are `"chased 0 session(s)"` (re-assumptions of already-contained session names; no new deny written) and only **2** are real chases (`"chased 1 session(s)"`), with deny-written delays of **4.21 s** and **4.87 s** (median **4.54 s**, max **4.87 s**, `n = 2`).
   - *Why it matters:* Inflates the sample size from `n = 2` to `n = 181` and disagrees with the corrected chase definition already applied in `scripts/phase2_trials.py` and `notes/phase2_step3_trials.md`.
   - *How to check the fix:* Filter `hops` by `action.startswith("chased ") and not action.startswith("chased 0")` on `data/step4_auto_20261217-142816.json`; confirm `n = 2`, delays 4.2 s and 4.9 s (median 4.5 s, max 4.9 s), and update line 57 to match.

2. **Stale header and minor reference-time slip (`notes/phase2_step2_sts_window.md`, lines 4 and 7).**
   - *What:* Line 4 still says `**Not run on AWS yet.**` even though Run 3 is reported at line 49. Line 7 says `"until about 290 s after the deny, because STS honoured the deny late (~282 s, one trial)"` — in Run 2 (`evidence/data/step4_auto_20261216-130712.json`), 290.3 s is after the *first decoy read*, while 281.69 s is after the *deny*.
   - *Why it matters:* Avoids confusing a reader checking the note against Run 2 / Run 3 raw data.
   - *How to check the fix:* Remove the stale "Not run on AWS yet" line (or mark it superseded by the Run 3 section) and state "about 290 s after the first decoy read (~282 s after the deny)" on line 7.

**Other checks (all OK, no changes needed):**
- *Numbers verified on Run 3 (`n = 1`):* `source_identity: False`, 0 non-null `sourceIdentity` in detector; deny written 5.42 s; stolen blocked SM 9.66 s, S3 11.09 s, earlier hop SM 12.82 s, STS 287.61 s; sibling 0/215 refused on all 4 services; 3 jewel reads before 9.6 s (2.22 s, 3.34 s, 9.51 s), 0 after; 4/4 hop reads after 9.51 s refused; undo first allow 10.00 s, complete 343.27 s.
- *Regression:* Undo rose from 126.2 s (Run 2, `n = 1`) to 343.3 s (Run 3, `n = 1`); already flagged in the note and ticket Context.
- *AWS hygiene:* Clean teardown and `check: nothing left` in `data/step4_demo_20261217-141702.log`; cost noted (~$0.25 est.).
- *Note for builder:* When re-submitting after fixing the note, tick the last two `Done when` boxes (Run 3 is already in `evidence/verify.py` since `7fbc8b4`) and attach the new commit hash so `gate.sh --commit <hash>` is natively GREEN.

**Round 2 — PASS** (2026-12-18, `antigravity`, re-reviewing commit `2cd0ea2`):
- **Gate:** `bash control/tools/gate.sh --commit 2cd0ea2` is **GATE: GREEN** (133 passed, 4 skipped; 18 board tool tests; 87/87 evidence claims).
- **Finding 1 (chase count):** Fixed. `notes/phase2_step2_sts_window.md` now reports `n = 2` real chases at 4.2 and 4.9 s (recomputed 4.21 and 4.87 s) and fixes the downstream "~5–6 s" lines; added cross-reference to `figures/phase2_trials.txt` (19 trials with a chase: per-trial median 4.5–7.3 s, max 8.9 s) verified.
- **Finding 2 (stale header / 290 s ref):** Fixed. Removed "Not run on AWS yet", updated heading to "done: run 3, below", and fixed line 7 to "about 290 s after the first decoy read (~282 s after the deny)".
- **Done when:** All 5 boxes ticked and verified. No regression beyond the previously noted undo spread.

## Log
- 2026-12-17 16:30 [chat] created (review) from NEXT.md, session 24
- 2026-12-17 21:56 [claude] commit 45ce1b4
- 2026-12-17 22:06 [antigravity] claimed review (start)
- 2026-12-17 22:09 [antigravity] review -> ready: CHANGES: 2 findings in notes/phase2_step2_sts_window.md (chase n=181 counted 179 chased-0 records; stale header/290s wording), see Review
- 2026-12-18 10:50 [claude] claimed: ready -> doing (AWS lease taken)
- 2026-12-18 10:51 [claude] doing -> review (AWS lease released): GATE: GREEN; check first: the chase line and lines 4-8 of notes/phase2_step2_sts_window.md
- 2026-12-18 15:16 [antigravity] claimed review (start)
- 2026-12-18 15:17 [antigravity] review -> done: PASS: gate green on 2cd0ea2 (87/87 evidence claims); both Round 1 findings fixed (n=2 real chases 4.2/4.9 s; stale header and 290 s/~282 s ref fixed); no regression
