#!/usr/bin/env bash
# Run the v2 learning set (tests/learning/) under the log-only "learning" Falco
# configuration and keep the raw Falco output, so the profile can be rebuilt from it.
#
# Usage: run_learning_set.sh <out_dir> [reps]
#   out_dir: e.g. results/phase7_learning_raw (raw per-node JSONL + manifest.csv)
set -euo pipefail

OUT_DIR="$1"
REPS="${2:-3}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

if [ -e "${OUT_DIR}" ] && [ -n "$(ls -A "${OUT_DIR}" 2>/dev/null)" ]; then
  echo "refusing to overwrite non-empty ${OUT_DIR}" >&2
  exit 1
fi
mkdir -p "${OUT_DIR}"

scripts/deploy_falco_config.sh learning

PIDS=$(scripts/collect_falco_logs.sh "${OUT_DIR}")
trap 'kill ${PIDS} 2>/dev/null || true' EXIT
sleep 5

MANIFEST="${OUT_DIR}/manifest.csv"
for rep in $(seq 1 "${REPS}"); do
  while IFS=, read -r learning_id workload script _rest; do
    [ "${learning_id}" = "learning_id" ] && continue
    SETTLE_SECONDS=5 scripts/run_baseline_case.sh "${learning_id}_rep${rep}" learning "${script}" "${MANIFEST}"
  done < tests/learning/learning_set.csv
done

sleep 5
echo "learning runs done: ${OUT_DIR}" >&2
