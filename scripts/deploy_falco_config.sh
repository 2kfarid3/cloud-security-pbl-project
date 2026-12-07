#!/usr/bin/env bash
# Deploy one named Falco rule configuration with Helm and wait until all Falco pods
# are Ready again. Always passes rules/helm_base_values.yaml first, so the non-rule
# flags install.sh set (json_output, rule_matching=all, tty) are never dropped.
#
# Helm is run WITHOUT --reuse-values on purpose: reuse would deep-merge the previous
# customRules map, so a rule file from an earlier config could stay mounted.
#
# Usage: deploy_falco_config.sh <baseline|baseline+v1|baseline+v2|learning|probe>
set -euo pipefail

CONFIG="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE="${ROOT}/rules/helm_base_values.yaml"
BASELINE="${ROOT}/rules/baseline_falco_values.yaml"
V1="${ROOT}/rules/improved_falco_values.yaml"
V2="${ROOT}/rules/pbl_v2_values.yaml"
LEARN="${ROOT}/rules/learning_falco_values.yaml"
PROBE="${ROOT}/rules/probe/field_probe_values.yaml"

case "${CONFIG}" in
  baseline)     FILES=(-f "${BASE}" -f "${BASELINE}") ;;
  baseline+v1)  FILES=(-f "${BASE}" -f "${BASELINE}" -f "${V1}") ;;
  baseline+v2)  FILES=(-f "${BASE}" -f "${BASELINE}" -f "${V2}") ;;
  learning)     FILES=(-f "${BASE}" -f "${LEARN}") ;;
  probe)        FILES=(-f "${BASE}" -f "${BASELINE}" -f "${V1}" -f "${PROBE}") ;;
  *) echo "unknown config: ${CONFIG}" >&2; exit 2 ;;
esac

helm upgrade falco falcosecurity/falco -n falco --version 9.2.2 "${FILES[@]}" --wait --timeout 10m
kubectl -n falco rollout status ds/falco --timeout=10m
# The DaemonSet rollout can report done a moment before the engine has loaded rules.
sleep 20
kubectl -n falco get pods -o wide
