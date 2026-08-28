#!/usr/bin/env bash
# The `vuln-scan` row of the production-skills probe, lifted out so this demo
# can run it against a chosen tree.
#
# Source: ~/dev/personal/production-skills/_shared/probes/verify-standard.sh,
#         section "14. security: RUN the scanners".
#
# WHAT IS VERBATIM AND WHAT IS NOT -- stated here rather than left to be
# assumed, because "copied from the real probe" is exactly the kind of claim
# that quietly stops being true:
#
#   VERBATIM  the CLASSIFICATION. The two regular expressions below, and the
#             three-way PASS / FAIL-with-count / FAIL-unproven split, are
#             character-for-character the probe's. `scripts/probe-fidelity.sh`
#             re-extracts them from the live probe and diffs them, so this
#             paragraph is checked rather than believed.
#
#   ADAPTED   the INVOCATION. The probe runs `govulncheck ./...` from PATH.
#             This demo pins the Go toolchain in a container, so govulncheck
#             runs there and this script classifies the captured stdout. The
#             adaptation is the reason the toolchain is passed in as an
#             argument instead of read from `go env`.
#
# Usage: vuln-scan-row.sh <govulncheck-output-file> <go.mod-dir> <goversion>
# Prints one row. Exits 0 on PASS, 1 on FAIL.
set -uo pipefail

OUT=${1:?usage: vuln-scan-row.sh <govulncheck-output-file> <go.mod-dir> <goversion>}
MODDIR=${2:?}
RAN=${3:?}

# A check that checked NOTHING must FAIL, not pass (preamble 4b). An empty or
# missing capture means the scanner did not run, which is an unproven gate --
# not a clean one. The probe reaches the same verdict by a different road: it
# gets no verdict string out of an empty $vout and falls to its else branch.
if [[ ! -s "$OUT" ]]; then
  echo "FAIL|vuln-scan|no govulncheck output at ${OUT} — the scanner did not run, so the gate is UNPROVEN, not clean"
  exit 1
fi

# --- verbatim from verify-standard.sh, with `go env GOVERSION` replaced by the
# --- toolchain argument, for the reason given above -------------------------
toolchain_note() {
  local ran pinned
  ran="$RAN"
  pinned=$(awk '/^go [0-9]/{print "go"$2; exit}' "${MODDIR}/go.mod" 2>/dev/null || echo "")
  if [[ -n "$pinned" && "$ran" != "$pinned" ]]; then
    printf '(ran under %s, but go.mod pins %s -- CI installs the PINNED one, so this count may not describe what ships)' "$ran" "$pinned"
  else
    printf '(under %s)' "$ran"
  fi
}

vout=$(cat "$OUT")
if grep -qE "affected by 0 vulnerabilities|No vulnerabilities found" <<<"$vout"; then
  echo "PASS|vuln-scan|govulncheck: 0 called vulnerabilities $(toolchain_note)"
  exit 0
elif found=$(grep -m1 -E 'affected by [0-9]+ vulnerabilit' <<<"$vout"); then
  echo "FAIL|vuln-scan|$found $(toolchain_note)"
  exit 1
else
  echo "FAIL|vuln-scan|govulncheck produced no verdict — gate unproven: $(head -1 <<<"$vout")"
  exit 1
fi
