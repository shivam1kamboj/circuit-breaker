#!/usr/bin/env bash
# Several explorer trials in a row, unattended (T-003). Each one is a full `demo` run through
# scripts/run_aws_experiment.sh, so each ends with its own teardown and leftover check.
#
#   caffeinate -is bash scripts/run_trials_batch.sh 12
#
# Never starts more than N trials (about $0.25 each at most). Stops early if the AWS login no longer
# works, if a trial leaves something behind, or if two trials in a row fail.
# RUNNER and LOGIN_CHECK exist only so the control flow can be tested without AWS.
set -uo pipefail
cd "$(dirname "$0")/.."

N="${1:?how many trials}"
case "$N" in ''|*[!0-9]*) echo "not a number: $N" >&2; exit 1 ;; esac
[ "$N" -ge 1 ] && [ "$N" -le 12 ] || { echo "1 to 12 trials" >&2; exit 1; }
RUNNER="${RUNNER:-bash scripts/run_aws_experiment.sh demo}"
LOGIN_CHECK="${LOGIN_CHECK:-.venv/bin/python -c \"import boto3; boto3.client('sts', region_name='us-east-2').get_caller_identity()\"}"
MODE_FILE="${MODE_FILE:-.run_mode}"

echo aws > "$MODE_FILE"
trap 'echo laptop > "$MODE_FILE"' EXIT
trap 'exit 130' INT TERM
export NO_SOURCE_IDENTITY=1 AUTO_STYLE=explorer
unset RENEW UNDO_CUTOFF ATTACK_SEED

ok=0 failed=0 in_a_row=0 why="all $N started"
for i in $(seq 1 "$N"); do
  if ! eval "$LOGIN_CHECK" >/dev/null 2>&1; then
    why="AWS login not working before trial $i"; break
  fi
  echo "## trial $i of $N started $(date)"
  $RUNNER
  rc=$?
  echo "## trial $i of $N ended $(date), exit code $rc"
  if [ "$rc" -eq 3 ]; then
    failed=$((failed + 1)); why="trial $i left something in AWS"; break
  elif [ "$rc" -ne 0 ]; then
    failed=$((failed + 1)); in_a_row=$((in_a_row + 1))
    [ "$in_a_row" -ge 2 ] && { why="two failed trials in a row"; break; }
  else
    ok=$((ok + 1)); in_a_row=0
  fi
done
echo "## batch over: $ok completed, $failed failed; $why"
[ "$ok" -eq "$N" ]
