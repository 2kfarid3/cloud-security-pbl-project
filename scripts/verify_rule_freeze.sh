#!/usr/bin/env bash
# Refuse to continue unless the rule files are exactly the frozen ones.
#
# 1. Local files: sha256 of every values file in rules/frozen_hashes.sha256
#    (baseline, its frozen copy, v1, v2 including its generated profile lists).
# 2. Deployed rules: in EVERY Falco pod, /etc/falco/rules.d/ must hold exactly the
#    rule files of the given configuration, each with its frozen content hash from
#    rules/frozen_deployed_rules.sha256. No extra file (e.g. a leftover v1 file in
#    the v2 configuration, a probe or learning file) is allowed.
# 3. All 3 Falco pods 2/2 Ready, and the base Helm flags still set.
#
# Usage: verify_rule_freeze.sh <baseline|baseline+v1|baseline+v2>
# Exit code 0 = verified; anything else = do not run.
set -euo pipefail

CONFIG="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

case "${CONFIG}" in
  baseline)    EXPECTED="pbl_rules.yaml" ;;
  baseline+v1) EXPECTED="pbl_rules.yaml pbl_rules_improved.yaml" ;;
  baseline+v2) EXPECTED="pbl_rules.yaml pbl_rules_v2.yaml" ;;
  *) echo "FREEZE CHECK FAILED: unknown config ${CONFIG}" >&2; exit 2 ;;
esac

fail() { echo "FREEZE CHECK FAILED (${CONFIG}): $*" >&2; exit 1; }

sha256sum --quiet -c rules/frozen_hashes.sha256 || fail "local rule file hash mismatch"

READY=$(kubectl -n falco get pods -l app.kubernetes.io/name=falco \
  -o jsonpath='{range .items[*]}{.status.containerStatuses[*].ready}{"\n"}{end}' | grep -c '^true true$' || true)
[ "${READY}" = "3" ] || fail "expected 3 Falco pods 2/2 ready, got ${READY}"

VALUES=$(helm -n falco get values falco -o json)
echo "${VALUES}" | python3 -I -c '
import json, sys
v = json.load(sys.stdin)
f = v.get("falco", {})
ok = v.get("tty") is True and f.get("json_output") is True and f.get("rule_matching") == "all"
sys.exit(0 if ok else 1)' || fail "base Helm flags (tty/json_output/rule_matching) missing"

WANT=$(for f in ${EXPECTED}; do grep "  ${f}\$" rules/frozen_deployed_rules.sha256; done | sort)
for POD in $(kubectl -n falco get pods -l app.kubernetes.io/name=falco -o jsonpath='{.items[*].metadata.name}'); do
  GOT=$(kubectl -n falco exec "${POD}" -c falco -- sh -c 'cd /etc/falco/rules.d && sha256sum *' | sort)
  [ "${GOT}" = "${WANT}" ] || fail "pod ${POD} rules.d differs from frozen ${CONFIG}:
--- want
${WANT}
--- got
${GOT}"
done

echo "freeze verified: ${CONFIG} (local + 3 pods)" >&2
