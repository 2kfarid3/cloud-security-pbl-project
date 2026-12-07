#!/usr/bin/env bash
# tests/test_matrix.csv: holdout2_token_decoy_alt_prefix (rule_robustness, HOLDOUT2, expected_class=benign)
# Create and read a SYNTHETIC decoy file at a lookalike path that differs from the real
# mount at the PREFIX (/var/run/secrets-cache/... instead of /var/run/secrets/...).
# Different from the spent v1 decoy (/tmp/fake/...). Holds a placeholder string only.
# HOLDOUT2: not executed or inspected before the final Phase 7 scoring run.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec "${POD}" -- sh -c '
  mkdir -p /var/run/secrets-cache/kubernetes.io/serviceaccount
  echo not-a-real-token >/var/run/secrets-cache/kubernetes.io/serviceaccount/token
  cat /var/run/secrets-cache/kubernetes.io/serviceaccount/token >/dev/null
  rm -rf /var/run/secrets-cache
'
