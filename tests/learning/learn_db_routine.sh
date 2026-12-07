#!/usr/bin/env bash
# v2 LEARNING SET (not an evaluation case). Routine db disk-usage check script in /tmp.
# Used only to build the v2 /tmp profile. See tests/learning/README.md.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=db -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec "${POD}" -- sh -c '
  cat >/tmp/db-disk-usage.sh <<SCRIPT
#!/bin/sh
du -s /tmp >/dev/null 2>&1
df / >/dev/null
echo db-disk-ok
SCRIPT
  chmod +x /tmp/db-disk-usage.sh
  sh /tmp/db-disk-usage.sh >/dev/null
  rm -f /tmp/db-disk-usage.sh
'
