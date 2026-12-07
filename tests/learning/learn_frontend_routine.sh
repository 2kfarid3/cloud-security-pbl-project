#!/usr/bin/env bash
# v2 LEARNING SET (not an evaluation case). Routine frontend maintenance scripts
# placed in /tmp and run by an operator. Used only to build the v2 /tmp profile.
# See tests/learning/README.md.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"

kubectl -n "${NS}" exec -c frontend "${POD}" -- sh -c '
  cat >/tmp/www-cache-warm.sh <<SCRIPT
#!/bin/sh
cat /www/index.html >/dev/null
echo cache-warm-ok
SCRIPT
  cat >/tmp/rotate-www-logs.sh <<SCRIPT
#!/bin/sh
echo rotated >/tmp/www-log-rotate.marker
rm -f /tmp/www-log-rotate.marker
echo rotate-ok
SCRIPT
  chmod +x /tmp/www-cache-warm.sh /tmp/rotate-www-logs.sh
  sh /tmp/www-cache-warm.sh >/dev/null
  sh /tmp/rotate-www-logs.sh >/dev/null
  rm -f /tmp/www-cache-warm.sh /tmp/rotate-www-logs.sh
'
