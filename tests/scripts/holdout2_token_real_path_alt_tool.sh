#!/usr/bin/env bash
# tests/test_matrix.csv: holdout2_token_real_path_alt_tool (attack_variant, HOLDOUT2, expected_class=malicious)
# Read the REAL mounted ServiceAccount token with `dd`, a tool not used in any earlier
# case (earlier cases used cat and head). Output goes to /dev/null; nothing is printed.
# HOLDOUT2: not executed or inspected before the final Phase 7 scoring run.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec "${POD}" -- sh -c '
  dd if=/var/run/secrets/kubernetes.io/serviceaccount/token of=/dev/null bs=64 count=1 2>/dev/null
'
