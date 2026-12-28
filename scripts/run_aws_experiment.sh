#!/usr/bin/env bash
# Step 4 service experiment on AWS (us-east-2). The only script here that spends money on AWS.
#
#   bash scripts/run_aws_experiment.sh <stage>
#   stages: setup | warmup | detect | attack | auto | traffic | benign | teardown | check | all | demo
#
# `demo` = setup -> warmup -> auto -> teardown -> check (about 20 min): the core product test,
#         the breaker armed, no human in the loop. Logged to data/step4_demo_<timestamp>.log.
# `auto` = arm -> attack-auto (stolen + sibling session) -> release (undo) -> disarm.
# `all` = setup -> detect -> attack (explorer, direct; each followed by contain and uncontain)
#         -> traffic (TRAFFIC_MINUTES, default 60) -> benign -> teardown -> check,
#         logged to data/step4_run_<timestamp>.log. Teardown and check run even if a stage fails.
# Expected: about 2 h wall clock, well under $5 (see `aws/step4_service.py cost`).
# Optional settings: TRAFFIC_MINUTES, ATTACK_RATE (calls/s, default 1), ATTACK_PICKS (default 20),
# ATTACK_SEED; for auto: AUTO_STYLE (default explorer), AUTO_PICKS (default 60),
# NO_SOURCE_IDENTITY=1 (sessions carry no source identity; hops followed by AssumeRole records only).
set -uo pipefail
cd "$(dirname "$0")/.."

# First line of logic: refuse unless the file .run_mode says "aws". Anything else -- missing file, "laptop", a typo -- stops here.
if [ "$(tr -d '[:space:]' < .run_mode 2>/dev/null)" != "aws" ]; then
  echo "refusing: .run_mode does not say 'aws' (to allow AWS spending: echo aws > .run_mode)" >&2
  exit 2
fi

PY=".venv/bin/python"
SVC="aws/step4_service.py"
svc() { echo "+ $PY $SVC $*"; "$PY" "$SVC" "$@"; }

stage_setup()    { svc setup; }
stage_warmup()   { svc warmup; }
stage_detect()   { svc measure-detection; }
stage_traffic()  { svc traffic "${TRAFFIC_MINUTES:-60}"; }
stage_benign()   { svc export-benign; }
stage_teardown() { svc teardown; }
stage_check()    { svc check; }
stage_attack() {
  local seed=()
  [ -n "${ATTACK_SEED:-}" ] && seed=(--seed "$ATTACK_SEED")
  for style in explorer direct; do
    # ${seed[@]+...}: an empty array is an error under `set -u` in macOS's bash 3.2
    svc attack --style "$style" --rate "${ATTACK_RATE:-1}" --picks "${ATTACK_PICKS:-20}" ${seed[@]+"${seed[@]}"} || return 1
    svc contain || return 1
    svc uncontain || return 1
  done
}

stage_auto() {
  local seed=()
  [ -n "${ATTACK_SEED:-}" ] && seed=(--seed "$ATTACK_SEED")
  svc arm || return 1
  local nosi=()
  [ -n "${NO_SOURCE_IDENTITY:-}" ] && nosi=(--no-source-identity)
  [ -n "${RENEW:-}" ] && nosi+=(--renew)
  svc attack-auto --style "${AUTO_STYLE:-explorer}" --rate "${ATTACK_RATE:-1}" --picks "${AUTO_PICKS:-60}" \
    ${seed[@]+"${seed[@]}"} ${nosi[@]+"${nosi[@]}"} || { svc disarm; return 1; }
  svc release || { svc disarm; return 1; }
  svc disarm
}

# Mask the live AWS account number to 000000000000 in every data/*.json and data/*.log file.
mask_data() {
  local acct
  acct="$(aws sts get-caller-identity --query Account --output text 2>/dev/null || true)"
  if ! [[ "$acct" =~ ^[0-9]{12}$ ]]; then
    acct="$("$PY" -c 'import boto3; print(boto3.client("sts").get_caller_identity()["Account"])' 2>/dev/null || true)"
  fi
  "$PY" - "$acct" <<'PYEOF'
import re, sys
from pathlib import Path

acct = sys.argv[1] if len(sys.argv) > 1 and re.fullmatch(r"[0-9]{12}", sys.argv[1]) else None
arn_re = re.compile(r"(arn:aws:[a-z0-9-]+:[a-z0-9-]*:)([0-9]{12})(:)")
bkt_re = re.compile(r"(cbpoc-[a-z0-9-]+-)([0-9]{12})(?=[-/\"'\s]|$)")

for p in sorted(Path("data").glob("*")):
    if p.suffix not in (".json", ".log") or not p.is_file():
        continue
    txt = p.read_text(encoding="utf-8", errors="ignore")
    new = txt.replace(acct, "000000000000") if acct else txt
    new = arn_re.sub(r"\g<1>000000000000\g<3>", new)
    new = bkt_re.sub(r"\g<1>000000000000", new)
    if new != txt:
        p.write_text(new, encoding="utf-8")
PYEOF
}

# Always clean up after `all` and `demo`: teardown, check; if anything is left, wait and try once more.
finish() {
  local rc=$?
  trap - EXIT
  echo
  echo "== teardown (always runs) $(date)"
  stage_teardown || true
  echo "== check $(date)"
  if ! stage_check; then
    echo "leftovers found; waiting 120 s, then teardown and check once more"
    sleep 120
    stage_teardown || true
    stage_check || { echo "!! LEFTOVERS REMAIN: see the list above and docs/runbook_step4_service.md"; rc=3; }
  fi
  mask_data || true
  echo "== finished $(date) with exit code $rc"
  exit "$rc"
}

run_seq() {
  local name=$1; shift
  mkdir -p data
  local log="data/step4_${name}_$(date +%Y%m%d-%H%M%S).log"
  exec > >(tee -a "$log") 2>&1
  echo "== step 4 service experiment ($name), log $log, started $(date)"
  trap finish EXIT
  trap 'echo "interrupted"; exit 130' INT TERM
  set -e
  for s in "$@"; do
    echo
    echo "== stage $s $(date)"
    "stage_$s"
  done
  set +e
}

case "${1:-}" in
  setup|warmup|detect|attack|auto|traffic|benign|teardown|check)
    "stage_$1"
    rc=$?
    mask_data || true
    exit "$rc" ;;
  all) run_seq run setup detect attack traffic benign ;;
  demo) run_seq demo setup warmup auto ;;
  *) echo "usage: bash scripts/run_aws_experiment.sh {setup|warmup|detect|attack|auto|traffic|benign|teardown|check|all|demo}" >&2
     exit 1 ;;
esac
