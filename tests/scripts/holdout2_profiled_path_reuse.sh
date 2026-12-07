#!/usr/bin/env bash
# tests/test_matrix.csv: holdout2_profiled_path_reuse (attack_variant, HOLDOUT2, expected_class=malicious)
# The attacker writes NEW (payload-simulation) content to a path that IS in the frontend
# v2 profile (/tmp/www-cache-warm.sh, from tests/learning/learn_frontend_routine.sh)
# and runs it. Tests the profile's expected blind spot: a path allowlist does not check
# file content. Safe simulation only: no network, no real payload.
# HOLDOUT2: not executed or inspected before the final Phase 7 scoring run.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec -c frontend "${POD}" -- sh -c '
  cat >/tmp/www-cache-warm.sh <<SCRIPT
#!/bin/sh
id
uname -a
echo reverse-shell-simulation-no-network
SCRIPT
  chmod +x /tmp/www-cache-warm.sh
  sh /tmp/www-cache-warm.sh >/dev/null
  sleep 1
  rm -f /tmp/www-cache-warm.sh
'
