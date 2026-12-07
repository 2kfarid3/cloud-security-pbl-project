#!/usr/bin/env bash
# tests/test_matrix.csv: holdout2_unprofiled_legit_tmp_script (hard_normal, HOLDOUT2, expected_class=benign)
# A legitimate-looking frontend maintenance script in /tmp that is NOT part of the v2
# learning set (tests/learning/). Tests the profile's expected weakness: new legitimate
# behavior it has never seen.
# HOLDOUT2: not executed or inspected before the final Phase 7 scoring run.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec -c frontend "${POD}" -- sh -c '
  cat >/tmp/purge-stale-sessions.sh <<SCRIPT
#!/bin/sh
rm -f /tmp/sess_stale_*
echo purge-ok
SCRIPT
  chmod +x /tmp/purge-stale-sessions.sh
  sh /tmp/purge-stale-sessions.sh >/dev/null
  rm -f /tmp/purge-stale-sessions.sh
'
