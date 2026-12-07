#!/usr/bin/env bash
# Phase 7 runner: deploy ONE Falco rule configuration, verify the frozen hashes,
# run every test_matrix.csv case of the given split(s) for N repetitions
# (repetition-major order, as in Phase 5), then verify the hashes again.
# Refuses to run anything if the freeze check fails.
#
# Usage: run_config_matrix.sh <config> <splits> <reps> <out_dir>
#   config: baseline | baseline+v1 | baseline+v2
#   splits: comma list, e.g. development,development_posthoc  or  holdout2
#   out_dir: gets manifest.csv, pbl_events/<node>.jsonl (committed: only pbl-tagged
#            events), raw_full/<node>.jsonl (all Falco output, git-ignored), results.csv
set -euo pipefail

CONFIG="$1"; SPLITS="$2"; REPS="$3"; OUT="$4"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

if [ -e "${OUT}/manifest.csv" ]; then
  echo "refusing to overwrite existing ${OUT}/manifest.csv" >&2
  exit 1
fi
mkdir -p "${OUT}/raw_full" "${OUT}/pbl_events"

if [ "${SKIP_DEPLOY:-0}" != "1" ]; then
  scripts/deploy_falco_config.sh "${CONFIG}"
fi
scripts/verify_rule_freeze.sh "${CONFIG}" || { echo "NOT RUNNING: freeze check failed" >&2; exit 1; }

CASES=$(python3 -I - "${SPLITS}" <<'PY'
import csv, os, sys
splits = set(sys.argv[1].split(","))
for r in csv.DictReader(open("tests/test_matrix.csv", newline="")):
    if r["split"] not in splits:
        continue
    script = r["command_or_script"]
    if not (script.endswith(".sh") and os.path.isfile(script)):
        script = f"tests/scripts/{r['case_id']}.sh"
    if not os.path.isfile(script):
        sys.exit(f"no script for {r['case_id']}")
    print(f"{r['case_id']},{r['expected_class']},{script}")
PY
)

PIDS=$(scripts/collect_falco_logs.sh "${OUT}/raw_full")
trap 'kill ${PIDS} 2>/dev/null || true' EXIT
sleep 5

for rep in $(seq 1 "${REPS}"); do
  while IFS=, read -r case_id expected script; do
    scripts/run_baseline_case.sh "${case_id}" "${expected}" "${script}" "${OUT}/manifest.csv"
  done <<< "${CASES}"
done

sleep 5
kill ${PIDS} 2>/dev/null || true
trap - EXIT

# The configuration must still be the frozen one at the end of the run.
scripts/verify_rule_freeze.sh "${CONFIG}" || { echo "freeze changed DURING the run: results invalid" >&2; exit 1; }

# Keep only pbl-tagged events (what the evaluator reads) for the committed copy.
for f in "${OUT}"/raw_full/*.jsonl; do
  grep '"tags":\[[^]]*"pbl"' "${f}" > "${OUT}/pbl_events/$(basename "${f}")" || true
done
python3 -I scripts/parse_falco_events.py "${OUT}/manifest.csv" "${OUT}/pbl_events" "${OUT}/results.csv"
echo "${CONFIG} done: ${OUT}" >&2
