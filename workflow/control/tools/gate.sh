#!/usr/bin/env bash
# The quality gate. Same command for every runner; a ticket goes to review only when this is green.
#   bash control/tools/gate.sh                  this folder as it is now: tests, evidence check, board check
#   bash control/tools/gate.sh aws              the same, plus: nothing left over in the AWS account
#   bash control/tools/gate.sh --commit <hash>  reviewers: the exact commit, in a throwaway copy that is
#                                               deleted afterwards, so another runner's unsaved work can't affect it
# Note: evidence/verify.py rewrites evidence/index.html and evidence/README.md as it runs.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY=python3
fail=0
step() { echo; echo "== $1"; }

WORK="$ROOT"
if [ "${1:-}" = "--commit" ]; then
  commit="${2:?give the commit hash}"
  git cat-file -e "$commit^{commit}" 2>/dev/null || { echo "not a commit: $commit"; exit 2; }
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/cbpoc-review.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  git archive "$commit" | tar -x -C "$WORK"
  echo "checking commit $(git rev-parse --short "$commit") in a throwaway copy"
  shift 2
fi

step "tests (pytest)"
(cd "$WORK" && "$PY" -m pytest -q -p no:cacheprovider 2>&1 | tail -5; exit "${PIPESTATUS[0]}") || fail=1

step "board tool tests"
BT="$WORK"
if [ ! -d "$WORK/control/tools" ]; then
  BT="$ROOT"
  echo "(this commit predates control/tools; the board tool is tested from the current folder)"
fi
(cd "$BT" && "$PY" -m pytest -q -p no:cacheprovider control/tools 2>&1 | tail -2; exit "${PIPESTATUS[0]}") || fail=1

step "evidence (every headline number recomputed)"
(cd "$WORK" && "$PY" evidence/verify.py 2>&1 | tail -3; exit "${PIPESTATUS[0]}") || fail=1

step "board"
"$PY" control/tools/board.py check || fail=1

step "no AWS account number in tracked files"
if [ -f "$WORK/scripts/check_no_account_id.py" ]; then
  (cd "$WORK" && "$PY" scripts/check_no_account_id.py) || fail=1
else
  "$PY" "$ROOT/scripts/check_no_account_id.py" "$WORK" || fail=1
fi

if [ "${1:-}" = "aws" ]; then
  step "AWS leftovers"
  bash scripts/run_aws_experiment.sh check || fail=1
fi

echo
if [ "$fail" -eq 0 ]; then echo "GATE: GREEN"; else echo "GATE: RED"; fi
exit "$fail"
