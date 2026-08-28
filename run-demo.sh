#!/usr/bin/env bash
# "govulncheck is green" and "this tree has no known-vulnerable dependencies"
# are DIFFERENT CLAIMS. This script proves it on a laptop.
#
# It builds one Go module in two shapes whose dependency manifests are BYTE-
# IDENTICAL and whose code differs only in which function of that dependency it
# calls, and scans both with two tools that answer two different questions:
#
#   govulncheck  reachability: does this tree CALL a known vulnerability?
#   syft + grype inventory:    does this artifact CONTAIN one?
#
# Shape (a) calls the vulnerable symbol; govulncheck reports it. Shape (b) has
# the identical dependency at the identical version, never calls it, and
# govulncheck reports CLEAN -- while an SBOM scan of the very same tree reports
# the CVEs. Neither tool is wrong. Believing either one answers the other's
# question is.
#
# Then it shows the same thing about the TOOLCHAIN: a fixture with no
# third-party dependencies at all reports one called vulnerability under
# go1.26.0 and zero under go1.26.6. Same source, same scanner, same database.
#
# Everything runs locally in throwaway containers. Every resource is `vrd-`
# prefixed so it cannot collide with anything else on this machine. No ports
# are opened -- nothing here listens.
#
#   ./run-demo.sh                              the validated run; exits 0
#   VRD_BREAK=patched-fixture ./run-demo.sh    exits 1 at step 6
#   VRD_BREAK=govulncheck-only ./run-demo.sh   exits 1 at step 9
#   ./teardown.sh                              removes everything
#
# THIS IS TOOLING SEMANTICS, NOT A RESEARCH RESULT. There is no paper behind
# this demo and it does not pretend there is one; see README.md.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BUILD="${HERE}/build"

# --- pins -------------------------------------------------------------------
# Every one of these is load-bearing and none of them is decoration.
#
# GO_NEW / GO_OLD: the two toolchains step 8 compares. If either floats, step 8
#   compares two unknown things and reports a difference it cannot attribute.
#   GO_OLD must be <= the `go` directive in fixtures/*/go.mod or the build fails
#   outright; GO_NEW must be >= the fixed version of GO-2026-4602 (go1.26.1) or
#   step 8's asserted difference disappears.
# SYFT/GRYPE: an SBOM format and a matcher. A different syft can catalog a
#   different set of components; a different grype can match at a different
#   granularity. Both change the number this demo prints.
# GOVULNCHECK_VER: the probe in production-skills was calibrated against
#   v1.7.0's exact output strings, and scripts/vuln-scan-row.sh reuses those
#   strings verbatim. A govulncheck that rephrases its verdict silently turns
#   the PASS branch into the "no verdict" branch.
GO_NEW="golang:1.26.6-bookworm"
GO_OLD="golang:1.26.0-bookworm"
SYFT_IMG="anchore/syft:v1.51.0"
GRYPE_IMG="anchore/grype:v0.117.0"
GOVULNCHECK_VER="v1.7.0"

# The advisory step 8 rests on. Named as a constant so the assertion message can
# say WHICH advisory went missing if the database moves under the demo.
TOOLCHAIN_OSV="GO-2026-4602"

VOL_CACHE="vrd-gocache"      # Go module + build cache, and the govulncheck bins
VOL_DB="vrd-grype-db"        # grype's vulnerability database
VOL_ART="vrd-artifacts"      # the built binary the SBOM is taken from
PULLED="${HERE}/.vrd-pulled-images"

BREAK="${VRD_BREAK:-}"

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\n\033[1;31m!! %s\033[0m\n' "$*" >&2; exit 1; }
ind()  { sed 's/^/  /'; }

# --- image inventory --------------------------------------------------------
# Record which images this run PULLED, so teardown can remove exactly those and
# not an image that was already on the machine for someone else's work. A
# teardown that removes images it did not bring is as much a bug as one that
# leaves its own behind.
mkdir -p "$BUILD"
[ -f "$PULLED" ] || : > "$PULLED"
ensure_image() { # ensure_image <ref>
  if docker image inspect "$1" >/dev/null 2>&1; then
    echo "  present already (not pulled by this demo): $1"
  else
    echo "  pulling: $1"
    docker pull -q "$1" >/dev/null
    echo "$1" >> "$PULLED"
  fi
}

# --- container runners ------------------------------------------------------
# The fixture source is mounted READ-ONLY. Nothing this demo runs may write
# into the tree it is scanning: a scanner that rewrote go.mod would make the
# second half of the run a measurement of the first half's side effects.
#
# GOTOOLCHAIN=local is not tidiness. With Go's default (`auto`), a `go`
# directive newer than the container's toolchain makes the container DOWNLOAD
# the newer toolchain and use it -- so `golang:1.26.0` would happily run
# go1.26.6, step 8 would compare a version against itself, and it would print
# two different image names while doing it.
gvc() { # gvc <image> <tag> <srcdir> <format-args...>
  local img="$1" tag="$2" src="$3"; shift 3
  docker run --rm --name "vrd-govulncheck-${tag}" \
    -v "${src}:/src:ro" \
    -v "${VOL_CACHE}:/cache" \
    -e GOTOOLCHAIN=local \
    -e GOPATH=/cache/gopath \
    -e GOMODCACHE=/cache/gopath/pkg/mod \
    -e GOCACHE="/cache/build-${tag}" \
    -e GOBIN="/cache/bin-${tag}" \
    -e GOFLAGS=-mod=readonly \
    -w /src "$img" sh -c '
      set -e
      # Built ONCE PER TOOLCHAIN, into a per-toolchain GOBIN. A single shared
      # govulncheck binary would be compiled by whichever container ran first,
      # and step 8 would then be comparing one toolchain analysed by another.
      [ -x "$GOBIN/govulncheck" ] || go install "golang.org/x/vuln/cmd/govulncheck@'"${GOVULNCHECK_VER}"'" >/dev/null 2>&1
      exec "$GOBIN/govulncheck" "$@"
    ' _ "$@" ./...
}

goversion_of() { # goversion_of <image>
  docker run --rm --name "vrd-goversion" -e GOTOOLCHAIN=local "$1" go env GOVERSION
}

# Count findings by the RESOLUTION govulncheck reached, from its JSON stream.
# The text summary says the same thing in prose; this reads the machine-
# readable form so the assertions below are not parsing English.
counts() { # counts <govulncheck-json-file> -> "called imported required"
  jq -rs '
    [ .[] | select(.finding) | .finding ] as $f
    | ($f | map(select(.trace[0].function != null)) | map(.osv) | unique) as $called
    | ($f | map(select(.trace[0].function == null and .trace[0].package != null)) | map(.osv) | unique) as $pkg
    | ($f | map(.osv) | unique) as $all
    | "\($called|length) \((($pkg-$called))|length) \((($all-$pkg-$called))|length)"
  ' "$1"
}
called_ids() { jq -rs '[ .[] | select(.finding) | .finding | select(.trace[0].function != null) | .osv ] | unique | join(" ")' "$1"; }
gvc_meta()   { jq -rs '[.[]|select(.config)][0].config | "govulncheck \(.scanner_version), db \(.db) last modified \(.db_last_modified), scan_level=\(.scan_level), go \(.go_version)"' "$1"; }

# ============================================================================
say "1/10  Inventory: what is on this machine, pinned, and what is NOT"
{
  echo "This demo makes a claim about TOOLING SEMANTICS. There is no paper"
  echo "behind it and it does not cite one. The sources are govulncheck's own"
  echo "documented reachability model and the SBOM specifications; see README.md."
  echo
  echo "host:"
  echo "  docker      $(docker version --format '{{.Server.Version}}')"
  echo "  arch        $(docker info --format '{{.Architecture}}') / $(docker info --format '{{.OperatingSystem}}')"
  echo "  jq          $(jq --version)"
  echo
  echo "pinned images (pulled if absent):"
} > "${HERE}/01-inventory.txt"
{
  ensure_image "$GO_NEW"
  ensure_image "$GO_OLD"
  ensure_image "$SYFT_IMG"
  ensure_image "$GRYPE_IMG"
} >> "${HERE}/01-inventory.txt" 2>&1

# The mechanism this demo would have preferred, and does not have. Batch 1's
# power-loss demo established the rule: when the intended mechanism is absent,
# SAY SO IN THE OUTPUT and supply an honest alternative. Never simulate quietly.
{
  echo
  echo "the SBOM scanner this demo would have preferred, and why it is not used:"
  if command -v osv-scanner >/dev/null 2>&1; then
    echo "  osv-scanner IS present ($(osv-scanner --version 2>&1 | head -1))."
    echo "  It is still not used: grype is pinned as a container image, and a"
    echo "  host binary would make the run depend on this laptop."
  else
    echo "  osv-scanner is NOT installed on this machine and is not available"
    echo "    in this environment. It would have been the tighter comparison:"
    echo "    it reads the SAME OSV database govulncheck reads, so a difference"
    echo "    between the two could not be blamed on the two tools consulting"
    echo "    different advisory sources."
    echo "  SUBSTITUTE: syft (CycloneDX SBOM) + grype (matcher), both pinned"
    echo "    container images. grype's database aggregates GitHub Security"
    echo "    Advisories, so it reports GHSA identifiers where govulncheck"
    echo "    reports GO- identifiers. Step 6 prints the CVE aliases beside"
    echo "    them so the two sets can be compared by a reader, rather than"
    echo "    asserted equal by this script."
    echo "  WHAT THAT COSTS: the identifier spaces are aligned by hand in the"
    echo "    README table, not mechanically here. That is a real gap and it"
    echo "    is listed in README's 'what this does NOT prove'."
  fi
  echo
  echo "govulncheck: ${GOVULNCHECK_VER}, installed inside each toolchain container"
  echo "no ports are opened by this demo; nothing here listens."
} >> "${HERE}/01-inventory.txt"
ind < "${HERE}/01-inventory.txt"

# ============================================================================
say "2/10  Two shapes of one module, differing only in which function they call"
FX_CALLED="${HERE}/fixtures/called"
FX_UNCALLED="${HERE}/fixtures/uncalled"

# --- negative path (a) ------------------------------------------------------
# VRD_BREAK=patched-fixture points the "uncalled" half of the run at a COPY of
# the fixture whose dependency has been moved to the fixed version. Everything
# downstream is unchanged. The SBOM scan then finds nothing, and step 6's
# assertion fails: a demo whose fixture is not actually vulnerable has not
# taught the lesson, it has shown two clean scans and narrated a different
# story over the top of them.
#
# It writes to build/, never to fixtures/. A break switch that edits tracked
# files leaves the repo dirty and the next run measuring the last run's damage.
if [ "$BREAK" = "patched-fixture" ]; then
  rm -rf "${BUILD}/patched"
  mkdir -p "${BUILD}/patched"
  cp "${FX_UNCALLED}/main.go" "${BUILD}/patched/main.go"
  sed 's|^require gopkg.in/yaml.v2 v2.2.2$|require gopkg.in/yaml.v2 v2.2.8|' \
    "${FX_UNCALLED}/go.mod" > "${BUILD}/patched/go.mod"
  grep -q 'v2.2.8' "${BUILD}/patched/go.mod" \
    || fail "the break switch failed to rewrite the dependency version; it would have run the UNPATCHED fixture while claiming to run a patched one."
  docker run --rm --name vrd-break-tidy \
    -v "${BUILD}/patched:/src" -v "${VOL_CACHE}:/cache" \
    -e GOTOOLCHAIN=local -e GOPATH=/cache/gopath -e GOMODCACHE=/cache/gopath/pkg/mod \
    -e GOCACHE=/cache/build-break -w /src "$GO_NEW" go mod tidy >/dev/null 2>&1 \
    || fail "the break switch could not resolve gopkg.in/yaml.v2 v2.2.8. Without a go.sum the patched fixture will not build, and the run would fail for a reason that has nothing to do with the property under test."
  [ -s "${BUILD}/patched/go.sum" ] \
    || fail "the break switch produced no go.sum for the patched fixture."
  FX_UNCALLED="${BUILD}/patched"
  printf '\033[1;33m   VRD_BREAK=patched-fixture: shape (b) is a COPY at gopkg.in/yaml.v2 v2.2.8 (the FIXED version)\033[0m\n'
fi

# `|| true` on both greps: grep exits 1 when it selects no lines, and under
# `set -e` that would kill the run on the case where a file was all comments --
# a no-match exit standing in for a failure is the fourth shape in the
# framework's list of shell gates that report the wrong thing.
code() { grep -v '^[[:space:]]*//' "$1" 2>/dev/null | grep -v '^[[:space:]]*$' || true; }

{
  echo "shape (a)  fixtures/called    yaml.Unmarshal  <- an affected symbol"
  echo "shape (b)  ${FX_UNCALLED#"${HERE}/"}  yaml.Marshal    <- not an affected symbol"
  echo
  echo "the dependency manifests, hashed:"
  for f in go.mod go.sum; do
    a=$(shasum -a 256 "${FX_CALLED}/$f" | awk '{print $1}')
    b=$(shasum -a 256 "${FX_UNCALLED}/$f" | awk '{print $1}')
    echo "  ${f}  (a) ${a}"
    echo "  ${f}  (b) ${b}"
  done
  echo
  echo "the difference between the two trees, comments and blank lines stripped"
  echo "(the comments differ, at length, and saying 'one line differs' while"
  echo " showing a diff full of prose would be a claim contradicted by its own"
  echo " evidence -- so the CODE is compared, and the count is printed):"
  diff -u <(code "${FX_CALLED}/main.go") <(code "${FX_UNCALLED}/main.go") | sed '1,2d' || true
} > "${HERE}/02-fixture-identity.txt"
CODE_DELTA=$(diff <(code "${FX_CALLED}/main.go") <(code "${FX_UNCALLED}/main.go") | grep -c '^[<>]' || true)
{ echo; echo "changed code lines: ${CODE_DELTA}"; } >> "${HERE}/02-fixture-identity.txt"
ind < "${HERE}/02-fixture-identity.txt"

if [ "$BREAK" != "patched-fixture" ]; then
  for f in go.mod go.sum; do
    cmp -s "${FX_CALLED}/$f" "${FX_UNCALLED}/$f" \
      || fail "fixtures/called/$f and fixtures/uncalled/$f differ. The two shapes must declare the IDENTICAL dependency at the IDENTICAL version, or the comparison below is between two different dependency sets and proves nothing about reachability."
  done
  echo "  => go.mod and go.sum are BYTE-IDENTICAL. The dependency set is the same set."
  echo "     ${CODE_DELTA} code lines differ, and the import line is not one of them."
fi

# ============================================================================
say "3/10  govulncheck on shape (a): the vulnerable symbol IS called"
GO_NEW_VER="$(goversion_of "$GO_NEW")"

# govulncheck's exit code is part of its verdict (3 = "vulnerabilities found"),
# so it must NOT be treated as a run failure. The run failed only if it
# produced nothing parseable. `set +e` around it, and the check is on the
# ARTIFACT, not on the status.
run_gvc_json() { # run_gvc_json <image> <tag> <srcdir> <out.json>
  local img="$1" tag="$2" src="$3" out="$4"
  set +e
  gvc "$img" "$tag" "$src" -format json > "$out" 2>"${out}.err"
  local rc=$?
  set -e
  jq -es 'length > 0' "$out" >/dev/null 2>&1 \
    || fail "govulncheck produced no parseable JSON for ${src} under ${img} (exit ${rc}): $(head -3 "${out}.err")"
}

run_gvc_json "$GO_NEW" "new" "$FX_CALLED" "${BUILD}/called.json"
# Text output too: it is what a human sees, and it is what the production-skills
# probe classifies. Exit code captured WITHOUT a pipe -- `cmd | tail` reports
# tail's exit, which is always 0.
set +e
gvc "$GO_NEW" "new" "$FX_CALLED" > "${HERE}/03-govulncheck-called.txt" 2>&1
RC_CALLED=$?
set -e
read -r C_CALL C_IMP C_REQ <<<"$(counts "${BUILD}/called.json")"
{
  echo
  echo "--- provenance ---"
  gvc_meta "${BUILD}/called.json"
  echo "govulncheck exit code: ${RC_CALLED}"
} >> "${HERE}/03-govulncheck-called.txt"
grep -E 'Vulnerability #|More info:|Found in:|Fixed in:|calls |Your code is affected|This scan' \
  "${HERE}/03-govulncheck-called.txt" | ind || true
[ "$C_CALL" -gt 0 ] \
  || fail "govulncheck reported 0 called vulnerabilities on the shape that CALLS yaml.Unmarshal. Either the pinned dependency is no longer in the vulnerability database, or the call graph did not reach it -- and in both cases the contrast the rest of this run is built on does not exist."
echo "  => CALLED: ${C_CALL}  [$(called_ids "${BUILD}/called.json")]   the gate is RED, correctly."
echo "     (present but not called: ${C_IMP} imported / ${C_REQ} required — the same three"
echo "      advisories move between these columns in step 4, without the tree changing.)"

# ============================================================================
say "4/10  govulncheck on shape (b): same dependency, symbol never called"
run_gvc_json "$GO_NEW" "new" "$FX_UNCALLED" "${BUILD}/uncalled.json"
set +e
gvc "$GO_NEW" "new" "$FX_UNCALLED" > "${HERE}/04-govulncheck-uncalled.txt" 2>&1
RC_UNCALLED=$?
set -e
read -r U_CALL U_IMP U_REQ <<<"$(counts "${BUILD}/uncalled.json")"
{
  echo
  echo "--- provenance ---"
  gvc_meta "${BUILD}/uncalled.json"
  echo "govulncheck exit code: ${RC_UNCALLED}"
} >> "${HERE}/04-govulncheck-uncalled.txt"
ind < "${HERE}/04-govulncheck-uncalled.txt"
[ "$U_CALL" -eq 0 ] \
  || fail "govulncheck reported ${U_CALL} CALLED vulnerabilities on the shape that never calls one. Shape (b) is not the control it claims to be."
echo "  => CALLED: 0.  Not called, but present: ${U_IMP} imported / ${U_REQ} required."
echo "     That sentence above -- \"Your code is affected by 0 vulnerabilities\" -- is the"
echo "     exact string production-skills' vuln-scan row greps for to emit PASS."

# ============================================================================
say "5/10  The SBOM of shape (b)'s SHIPPED BINARY"
# Deliberately the binary and not the source directory. A source scan can be
# waved away as "that is just go.mod, we would strip it". The vulnerable module
# is recorded in the compiled artifact's own build info, so this is a statement
# about the thing that ships.
docker volume create "$VOL_ART" >/dev/null
docker run --rm --name vrd-build \
  -v "${FX_UNCALLED}:/src:ro" -v "${VOL_CACHE}:/cache" -v "${VOL_ART}:/out" \
  -e GOTOOLCHAIN=local -e GOPATH=/cache/gopath -e GOMODCACHE=/cache/gopath/pkg/mod \
  -e GOCACHE=/cache/build-new -e GOFLAGS=-mod=readonly \
  -w /src "$GO_NEW" sh -c 'CGO_ENABLED=0 go build -trimpath -o /out/uncalled-bin .' \
  || fail "shape (b) did not build; there is no artifact to take an SBOM of."

docker run --rm --name vrd-syft -v "${VOL_ART}:/out" "$SYFT_IMG" \
  /out/uncalled-bin -o cyclonedx-json > "${HERE}/05-sbom-uncalled.cyclonedx.json" 2>"${BUILD}/syft.err" \
  || fail "syft failed: $(head -3 "${BUILD}/syft.err")"

SBOM_N=$(jq '.components | length' "${HERE}/05-sbom-uncalled.cyclonedx.json")
[ "$SBOM_N" -gt 0 ] \
  || fail "the SBOM has zero components. An empty inventory scanned clean is not a clean artifact, it is an unmeasured one."
echo "  syft cataloged ${SBOM_N} component(s) from the compiled binary:"
jq -r '.components[] | "    \(.name)  \(.version // "-")  (\(.type))"' "${HERE}/05-sbom-uncalled.cyclonedx.json"
if [ -s "${BUILD}/syft.err" ]; then
  echo "  syft wrote to stderr (kept, not silenced):"
  sed 's/^/    /' "${BUILD}/syft.err"
else
  echo "  syft wrote nothing to stderr."
fi
echo "  note: the binary's build info names the toolchain too -- stdlib is a"
echo "        COMPONENT of this SBOM. The inventory knows what step 8 is about."
YAML_IN_SBOM=$(jq -r '[.components[] | select(.name=="gopkg.in/yaml.v2")] | length' "${HERE}/05-sbom-uncalled.cyclonedx.json")
[ "$YAML_IN_SBOM" -ge 1 ] \
  || fail "gopkg.in/yaml.v2 is NOT in the SBOM of the binary that imports it. The inventory is wrong, and any verdict drawn from it below would be about a different artifact."

# ============================================================================
say "6/10  The SAME tree, scanned as an inventory instead of a call graph"
docker volume create "$VOL_DB" >/dev/null
set +e
docker run --rm --name vrd-grype \
  -v "${HERE}:/host:ro" -v "${VOL_DB}:/dbcache" -e GRYPE_DB_CACHE_DIR=/dbcache \
  "$GRYPE_IMG" "sbom:/host/05-sbom-uncalled.cyclonedx.json" -o json \
  > "${BUILD}/grype.json" 2>"${BUILD}/grype.err"
RC_GRYPE=$?
set -e
[ "$RC_GRYPE" -eq 0 ] || fail "grype failed (exit ${RC_GRYPE}): $(tail -3 "${BUILD}/grype.err")"
docker run --rm --name vrd-grype-table \
  -v "${HERE}:/host:ro" -v "${VOL_DB}:/dbcache" -e GRYPE_DB_CACHE_DIR=/dbcache \
  "$GRYPE_IMG" "sbom:/host/05-sbom-uncalled.cyclonedx.json" -o table \
  > "${BUILD}/grype.table" 2>/dev/null || true

G_N=$(jq '.matches | length' "${BUILD}/grype.json")
{
  echo "grype $(jq -r '.descriptor.version' "${BUILD}/grype.json")"
  echo "vulnerability database: schema $(jq -r '.descriptor.db.status.schemaVersion' "${BUILD}/grype.json"), built $(jq -r '.descriptor.db.status.built' "${BUILD}/grype.json")"
  echo
  cat "${BUILD}/grype.table"
  echo
  echo "identifiers, with aliases -- grype speaks GHSA, govulncheck speaks GO-:"
  jq -r '.matches[] | "  \(.vulnerability.id)  severity=\(.vulnerability.severity)  fixed-in=\((.vulnerability.fix.versions // ["-"])|join(","))  aliases=\([.relatedVulnerabilities[].id]|join(","))"' "${BUILD}/grype.json"
  echo
  echo "grype wrote this to stderr, and it is kept rather than silenced --"
  echo "it is the tool stating its own granularity, which is the whole subject:"
  sed 's/^/  /' "${BUILD}/grype.err"
} > "${HERE}/06-grype-uncalled.txt"
ind < "${HERE}/06-grype-uncalled.txt"

# THE assertion of the whole demo's honesty. If the fixture is not actually
# vulnerable, there is nothing to be blind to, and the "govulncheck missed it"
# story would be a story about a tree with nothing in it.
if [ "$G_N" -eq 0 ]; then
  SBOM_COMPONENTS=$(jq -r '[.components[] | "\(.name)@\(.version // "-")"] | join(", ")' "${HERE}/05-sbom-uncalled.cyclonedx.json")
  fail "the SBOM scan of shape (b) found NOTHING.

   That means the fixture is not actually vulnerable, so this run did not
   demonstrate a divergence -- it demonstrated two clean scans, and would have
   narrated a lesson over the top of them.

   govulncheck reporting 0 called vulnerabilities is only interesting when
   something IS there to be called. Nothing was.

   the inventory that came back clean: ${SBOM_COMPONENTS}
   grype ${GRYPE_IMG}, db built $(jq -r '.descriptor.db.status.built' "${BUILD}/grype.json")"
fi
echo "  => the SBOM scan reports ${G_N} vulnerable component match(es) in the tree govulncheck called clean."

# ============================================================================
say "7/10  The two verdicts, side by side, each labelled with what produced it"
{
  # ASCII only in the padded columns. printf pads by BYTES, so an em-dash --
  # three bytes, one column -- shifts every following field by two and the
  # table stops lining up exactly where a reader is trying to compare numbers.
  printf '%-14s | %-34s | %s\n' "shape" "govulncheck (reachability, symbol)" "syft+grype (inventory, module)"
  printf '%-14s-+-%-34s-+-%s\n' "--------------" "----------------------------------" "------------------------------"
  printf '%-14s | %-34s | %s\n' "(a) called"   "${C_CALL} CALLED  -> gate RED"  "not scanned (a) - see note"
  printf '%-14s | %-34s | %s\n' "(b) uncalled" "0 CALLED  -> gate GREEN"        "${G_N} match(es) -> gate RED"
  echo
  echo "produced by:"
  echo "  govulncheck : $(gvc_meta "${BUILD}/uncalled.json")"
  echo "  grype       : $(jq -r '.descriptor.version' "${BUILD}/grype.json"), db schema $(jq -r '.descriptor.db.status.schemaVersion' "${BUILD}/grype.json") built $(jq -r '.descriptor.db.status.built' "${BUILD}/grype.json")"
  echo "  syft        : ${SYFT_IMG}"
  echo
  echo "note on the empty cell: shape (a) and shape (b) declare a BYTE-IDENTICAL"
  echo "dependency set (step 2 asserts it with cmp, not with prose), so their"
  echo "SBOMs carry the same component at the same version and grype returns the"
  echo "same ${G_N} match(es). Scanning it again would print the same row twice"
  echo "and prove nothing new. The interesting cell is the one that DIVERGES."
  echo
  echo "the row that matters is the bottom one:"
  echo "  one tree, one moment, two tools, opposite verdicts, neither wrong."
  echo "  govulncheck answers 'is a known vulnerability REACHED?'  -> no."
  echo "  grype answers      'is a known vulnerability PRESENT?'   -> yes."
} > "${HERE}/07-verdicts.txt"
ind < "${HERE}/07-verdicts.txt"

# ============================================================================
say "8/10  The count is a property of the TOOLCHAIN, not only of the code"
GO_OLD_VER="$(goversion_of "$GO_OLD")"
[ "$GO_NEW_VER" != "$GO_OLD_VER" ] \
  || fail "both containers report ${GO_NEW_VER}. The two images resolved to the same toolchain, so this step would compare a version against itself while printing two image names."

run_gvc_json "$GO_OLD" "old" "${HERE}/fixtures/toolchain" "${BUILD}/tc-old.json"
run_gvc_json "$GO_NEW" "new" "${HERE}/fixtures/toolchain" "${BUILD}/tc-new.json"
set +e
gvc "$GO_OLD" "old" "${HERE}/fixtures/toolchain" > "${BUILD}/tc-old.txt" 2>&1; RC_TC_OLD=$?
gvc "$GO_NEW" "new" "${HERE}/fixtures/toolchain" > "${BUILD}/tc-new.txt" 2>&1; RC_TC_NEW=$?
set -e
read -r O_CALL O_IMP O_REQ <<<"$(counts "${BUILD}/tc-old.json")"
read -r N_CALL N_IMP N_REQ <<<"$(counts "${BUILD}/tc-new.json")"

# The row the vuln-scan gate would print for each, from the SAME classifier.
set +e
ROW_OLD=$(bash "${HERE}/scripts/vuln-scan-row.sh" "${BUILD}/tc-old.txt" "${HERE}/fixtures/toolchain" "$GO_OLD_VER"); RC_ROW_OLD=$?
ROW_NEW=$(bash "${HERE}/scripts/vuln-scan-row.sh" "${BUILD}/tc-new.txt" "${HERE}/fixtures/toolchain" "$GO_NEW_VER"); RC_ROW_NEW=$?
set -e

{
  echo "fixtures/toolchain: $(grep -c . "${HERE}/fixtures/toolchain/main.go") non-empty lines of Go, ZERO third-party dependencies."
  echo "sha256(main.go) = $(shasum -a 256 "${HERE}/fixtures/toolchain/main.go" | awk '{print $1}')"
  echo "The same bytes were scanned twice. Only the toolchain changed."
  echo
  printf '%-36s | %-6s | %-8s | %-8s | %s\n' "toolchain" "CALLED" "imported" "required" "vuln-scan row"
  printf '%-36s-+-%-6s-+-%-8s-+-%-8s-+-%s\n' "------------------------------------" "------" "--------" "--------" "-------------"
  printf '%-36s | %-6s | %-8s | %-8s | %s\n' "$GO_OLD_VER ($GO_OLD)" "$O_CALL" "$O_IMP" "$O_REQ" "${ROW_OLD%%|*} (exit ${RC_ROW_OLD})"
  printf '%-36s | %-6s | %-8s | %-8s | %s\n' "$GO_NEW_VER ($GO_NEW)" "$N_CALL" "$N_IMP" "$N_REQ" "${ROW_NEW%%|*} (exit ${RC_ROW_NEW})"
  echo
  echo "called under ${GO_OLD_VER}: $(called_ids "${BUILD}/tc-old.json")"
  echo "called under ${GO_NEW_VER}: $(called_ids "${BUILD}/tc-new.json" | sed 's/^$/(none)/')"
  echo
  echo "both scans used the same govulncheck and the same database:"
  echo "  old: $(gvc_meta "${BUILD}/tc-old.json")"
  echo "  new: $(gvc_meta "${BUILD}/tc-new.json")"
  echo
  echo "$ROW_OLD"
  echo "$ROW_NEW"
} > "${HERE}/08-toolchain-dependence.txt"
ind < "${HERE}/08-toolchain-dependence.txt"

[ "$O_CALL" -gt "$N_CALL" ] \
  || fail "the two toolchains reported the same called count (${O_CALL} vs ${N_CALL}).
   This step asserts that ${TOOLCHAIN_OSV} (os.ReadDir; fixed in go1.26.1) is
   CALLED under ${GO_OLD_VER} and absent under ${GO_NEW_VER}. If the advisory was
   withdrawn or its symbol list changed, the fixture needs a new advisory --
   not a softer assertion."
[ "$RC_ROW_OLD" -eq 1 ] && [ "$RC_ROW_NEW" -eq 0 ] \
  || fail "the production-skills vuln-scan row did not flip between the two toolchains (old exit ${RC_ROW_OLD}, new exit ${RC_ROW_NEW}). The point of this step is that the GATE's verdict, not merely a number, moves with the toolchain."
echo "  => same bytes, same scanner, same database: ${O_CALL} called under ${GO_OLD_VER}, ${N_CALL} under ${GO_NEW_VER}."
echo "     The production-skills vuln-scan row is FAIL under one and PASS under the other,"
echo "     with no change to the source. A vulnerability count quoted without its toolchain"
echo "     version beside it is not a measurement."

# ============================================================================
say "9/10  The gate this cashes: what a govulncheck-only gate does NOT cover"
set +e
FID=$(bash "${HERE}/scripts/probe-fidelity.sh"); RC_FID=$?
ROW_V=$(bash "${HERE}/scripts/vuln-scan-row.sh" "${HERE}/04-govulncheck-uncalled.txt" "$FX_UNCALLED" "$GO_NEW_VER"); RC_V=$?
ROW_S=$(bash "${HERE}/scripts/sbom-scan-row.sh" "${BUILD}/grype.json"); RC_S=$?
set -e
{
  echo "fidelity of the copied classifier (exit ${RC_FID}):"
  echo "$FID" | ind
  echo
  echo "against shape (b) -- the tree with the vulnerable dependency it never calls:"
  echo
  echo "  gate A: vuln-scan only  (what production-skills' supply_chain.vuln_scan is today)"
  echo "    $ROW_V"
  echo "    exit ${RC_V}"
  echo
  echo "  gate B: vuln-scan + sbom-scan  (what this demo argues it should be)"
  echo "    $ROW_V"
  echo "    $ROW_S"
  echo "    exit $(( RC_V || RC_S ))"
  echo
  echo "note the parenthetical the real probe attached to its own PASS above:"
  echo "  \"ran under ${GO_NEW_VER}, but go.mod pins go1.26.0\". That is the probe's"
  echo "  own toolchain guard firing, correctly, on this very run -- and step 8 is"
  echo "  what it is guarding against. The guard is a WARNING inside a PASS row,"
  echo "  so it does not change the exit code; a reader who takes the exit code"
  echo "  and discards the text loses exactly the caveat that mattered."
} > "${HERE}/09-gate-rows.txt"
ind < "${HERE}/09-gate-rows.txt"

[ "$RC_FID" -eq 0 ] || [ "$RC_FID" -eq 2 ] \
  || fail "the copied vuln-scan classifier has drifted from the live probe (exit ${RC_FID}); step 9's rows do not describe the real gate."
if [ "$RC_FID" -eq 2 ]; then
  echo "  note: the production-skills probe is not on this machine, so the fidelity of"
  echo "        scripts/vuln-scan-row.sh was NOT verified here. It is not assumed."
fi

# --- negative path (b) ------------------------------------------------------
if [ "$BREAK" = "govulncheck-only" ]; then
  [ "$RC_V" -eq 0 ] || fail "unreachable: gate A was expected to pass on shape (b)."
  fail "VRD_BREAK=govulncheck-only: gate A ran, and it is GREEN.

   $ROW_V

   That green is TRUE and it is not the claim anyone reads it as. It says:
   nothing in this tree calls a known vulnerability, under ${GO_NEW_VER}, against
   the database as of $(jq -rs '[.[]|select(.config)][0].config.db_last_modified' "${BUILD}/uncalled.json").

   It does NOT say, and this run measured every one of them:
     - that the tree has no known-vulnerable dependency. It has $(jq -r '[.matches[].artifact.name]|unique|length' "${BUILD}/grype.json") such
       component, $(jq -r '[.matches[].artifact.name+"@"+.matches[].artifact.version]|unique|join(", ")' "${BUILD}/grype.json" 2>/dev/null || echo "gopkg.in/yaml.v2"), matching ${G_N} advisories:
       $(jq -r '[.matches[].vulnerability.id]|unique|join(", ")' "${BUILD}/grype.json").
     - that the SHIPPED BINARY is free of it. 05-sbom-uncalled.cyclonedx.json is
       the inventory of the compiled artifact, and the component is in it.
     - that the count will hold across toolchains. fixtures/toolchain, byte for
       byte unchanged, reported ${O_CALL} called under ${GO_OLD_VER} and ${N_CALL} under
       ${GO_NEW_VER} in step 8 -- a gate FAIL and a gate PASS over identical source.

   And one thing this run did NOT measure, said as such rather than folded in
   with the three above: a static call graph cannot see a call it cannot
   resolve -- reflection, cgo, a loaded plugin, \`go:linkname\`. govulncheck
   documents this; this demo does not exercise it, and does not get to claim it.

   Exiting non-zero because a gate that answers only the reachability question
   while being read as the inventory answer is the specific failure this demo
   exists to prevent. Gate B, run above, exits $(( RC_V || RC_S ))."
fi

[ "$RC_V" -eq 0 ] \
  || fail "gate A (vuln-scan only) did not report GREEN on shape (b) (exit ${RC_V}). The whole argument of this step is that it DOES -- correctly -- so if it is red here the demo is not showing what it claims."
[ "$RC_S" -eq 1 ] \
  || fail "gate B's sbom-scan row did not report RED on shape (b) (exit ${RC_S}). The pair adds nothing if its second half cannot see what the first half misses, and this step would be decoration."
echo "  => gate A: exit ${RC_V} (GREEN, and correct).  gate B: exit 1 (RED, and correct)."
echo "     Same tree, same instant. The pair is not redundancy; the second row answers"
echo "     a question the first one never asked."

# ============================================================================
say "10/10  What was proven"
cat <<TXT
  A Go module with a known-vulnerable dependency, at a version three advisories
  name, was scanned by two tools at the same instant:

    govulncheck  0 called vulnerabilities  -> the production-skills vuln-scan
                                              row emits PASS, verbatim
    syft + grype ${G_N} matching advisories        -> the same tree, the same binary

  Neither tool is wrong. govulncheck's answer is precise and correctly scoped:
  it reports what it can PROVE is called. grype's answer is precise and
  correctly scoped too: it reports what is THERE. The defect is in the reader
  who takes one as an answer to the other's question.

  And the number itself moved with the toolchain: fixtures/toolchain, byte for
  byte unchanged, reported ${O_CALL} called under ${GO_OLD_VER} and ${N_CALL} under ${GO_NEW_VER} --
  a gate FAIL and a gate PASS over identical source. Quote a vulnerability
  count without the toolchain version beside it and you have quoted nothing.

  Evidence: 01-inventory.txt .. 09-gate-rows.txt
  Prove it can fail:  VRD_BREAK=patched-fixture ./run-demo.sh   (exits 1, step 6)
                      VRD_BREAK=govulncheck-only ./run-demo.sh  (exits 1, step 9)
  Tear down with:     ./teardown.sh
TXT
