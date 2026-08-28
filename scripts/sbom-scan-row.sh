#!/usr/bin/env bash
# The row the production-skills probe does NOT have today, and which this demo
# is the argument for: scan the SBOM of the artifact, at MODULE granularity,
# and fail on a known-vulnerable component whether or not anything calls it.
#
# This is deliberately not a reachability check. Its whole value is that it
# answers a different question from `vuln-scan`:
#
#   vuln-scan  : "does this tree CALL a known vulnerability?"   (govulncheck)
#   sbom-scan  : "does this artifact CONTAIN one?"              (grype/OSV)
#
# Neither answer implies the other, which is the property the demo proves.
#
# Usage: sbom-scan-row.sh <grype-json-file>
# Prints one row. Exits 0 on PASS (nothing found), 1 on FAIL (findings, or the
# scan did not produce a readable result).
set -uo pipefail

GJ=${1:?usage: sbom-scan-row.sh <grype-json-file>}

# Empty input is a FAILED gate, not a clean one -- the same rule the vuln-scan
# row applies to an empty govulncheck capture. A scanner that did not run and
# a scanner that found nothing must never share an exit code.
if [[ ! -s "$GJ" ]]; then
  echo "FAIL|sbom-scan|no grype output at ${GJ} — the SBOM scan did not run, so the gate is UNPROVEN, not clean"
  exit 1
fi

# `.matches` must EXIST. A malformed document where jq yields null would
# otherwise count as zero matches and PASS, which is the empty-input defect
# arriving through the parser instead of through the filesystem.
if ! jq -e 'has("matches")' "$GJ" >/dev/null 2>&1; then
  echo "FAIL|sbom-scan|${GJ} has no .matches key — not a grype JSON document, so the gate is UNPROVEN"
  exit 1
fi

n=$(jq '.matches | length' "$GJ")
dbbuilt=$(jq -r '.descriptor.db.status.built // "unknown"' "$GJ")
gver=$(jq -r '.descriptor.version // "unknown"' "$GJ")

if [[ "$n" -eq 0 ]]; then
  echo "PASS|sbom-scan|grype ${gver}: 0 vulnerable components in the SBOM (vuln-db built ${dbbuilt})"
  exit 0
fi

ids=$(jq -r '[.matches[].vulnerability.id] | unique | join(", ")' "$GJ")
echo "FAIL|sbom-scan|grype ${gver}: ${n} vulnerable component match(es) in the SBOM — ${ids} (vuln-db built ${dbbuilt})"
exit 1
