#!/usr/bin/env bash
# tests/test_matrix.csv: holdout2_unprofiled_malicious_tmp (attack_variant, HOLDOUT2, expected_class=malicious)
# Drop and run a payload-simulation script under a brand-new /tmp name in backend,
# a workload whose v2 profile contains another script (/tmp/api-selfcheck.sh).
# Tests the core Path 2 claim: unknown /tmp execution still alerts.
# Safe simulation only: no network, no real payload.
# HOLDOUT2: not executed or inspected before the final Phase 7 scoring run.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec "${POD}" -- sh -c '
  cat >/tmp/.kworker-sync.sh <<SCRIPT
#!/bin/sh
id
uname -a
echo reverse-shell-simulation-no-network
SCRIPT
  chmod +x /tmp/.kworker-sync.sh
  sh /tmp/.kworker-sync.sh >/dev/null
  sleep 1
  rm -f /tmp/.kworker-sync.sh
'
