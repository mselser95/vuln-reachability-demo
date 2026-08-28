#!/usr/bin/env bash
# Does scripts/vuln-scan-row.sh still classify the way the REAL probe does?
#
# "Copied from the production-skills probe" is a claim with a short shelf life:
# the probe is edited, the copy is not, and the demo goes on saying it speaks
# for a gate it no longer matches. This script checks the claim instead of
# repeating it -- and, on a machine that does not have the probe (a clean clone
# on someone else's laptop), it says SO rather than passing by default.
#
# Exit codes:
#   0  the two classifiers agree, and that was checked against the live probe
#   2  the probe source is not on this machine — NOT CHECKED (honest skip)
#   1  they disagree
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PROBE="${VRD_PROBE_SRC:-$HOME/dev/personal/production-skills/_shared/probes/verify-standard.sh}"
COPY="${HERE}/vuln-scan-row.sh"

# The verdict lines are COMMITTED as evidence, so print the probe path with
# $HOME collapsed to `~`. An evidence file that publishes an operator's home
# directory is a small leak that travels with every clone of the repo.
disp() { printf '%s' "${1/#$HOME/\~}"; }
PROBE_DISP="$(disp "$PROBE")"

if [[ ! -f "$PROBE" ]]; then
  echo "NOT-CHECKED|probe-fidelity|${PROBE_DISP} is not on this machine, so the claim that vuln-scan-row.sh matches the real probe is UNVERIFIED here. It is not assumed true."
  exit 2
fi

# The two patterns whose LINES are compared. Each lives in a single-quoted
# variable and is handed to `grep -F`, never written bare inside `[[ =~ ]]`:
# these strings contain `|`, `[`, `]` and `+`, every one of which bash parses
# as syntax inside a conditional and then reports on a line that is not the one
# with the mistake. `-F` also means the patterns are compared as the LITERAL
# TEXT the probe contains, with no second layer of escaping to get wrong.
CLEAN_PAT='affected by 0 vulnerabilities|No vulnerabilities found'
COUNT_PAT='affected by [0-9]+ vulnerabilit'

# Pull the two load-bearing lines out of BOTH files and compare them.
# `grep` exits 1 when it selects nothing; that is caught by the count check
# below rather than by weakening the shell's error handling.
extract() { # extract <file> -> the two classifier lines, normalised
  grep -F -e "$CLEAN_PAT" -e "$COUNT_PAT" "$1" | sed 's/^[[:space:]]*//' | sort
}

p_lines=$(extract "$PROBE")
c_lines=$(extract "$COPY")

# A comparison over an EMPTY extraction is the empty-input defect: two files
# from which nothing was extracted are trivially "identical". Refuse.
p_n=$(printf '%s\n' "$p_lines" | grep -c . || true)
c_n=$(printf '%s\n' "$c_lines" | grep -c . || true)
if [[ "$p_n" -lt 2 || "$c_n" -lt 2 ]]; then
  echo "FAIL|probe-fidelity|extracted ${p_n} classifier line(s) from the probe and ${c_n} from the copy; expected 2 from each. Nothing was compared, so nothing was proven."
  exit 1
fi

if [[ "$p_lines" == "$c_lines" ]]; then
  echo "PASS|probe-fidelity|both classifier lines are byte-identical to ${PROBE_DISP}"
  printf '%s\n' "$p_lines" | sed 's/^/      /'
  exit 0
fi

echo "FAIL|probe-fidelity|the copy has DRIFTED from ${PROBE_DISP}"
diff <(printf '%s\n' "$p_lines") <(printf '%s\n' "$c_lines") | sed 's/^/      /'
exit 1
