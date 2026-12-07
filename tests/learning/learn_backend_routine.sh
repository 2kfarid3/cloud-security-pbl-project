#!/usr/bin/env bash
# v2 LEARNING SET (not an evaluation case). Routine backend self-check script in /tmp.
# Used only to build the v2 /tmp profile. See tests/learning/README.md.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec "${POD}" -- sh -c '
  cat >/tmp/api-selfcheck.sh <<SCRIPT
#!/bin/sh
cat /etc/hostname >/dev/null
echo api-selfcheck-ok
SCRIPT
  chmod +x /tmp/api-selfcheck.sh
  sh /tmp/api-selfcheck.sh >/dev/null
  rm -f /tmp/api-selfcheck.sh
'
