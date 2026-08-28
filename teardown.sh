#!/usr/bin/env bash
# Removes everything run-demo.sh created. Safe to run more than once.
#
# Every docker resource this demo makes is `vrd-` prefixed, so this cannot
# reach another project's containers, volumes or images on the same machine.
# It deliberately does NOT delete the numbered evidence files: those are the
# captured output of a real run and are meant to be readable without running
# anything.
#
# It reports what it ACTUALLY removed, checking FIRST rather than echoing after
# a command whose exit code says nothing -- `docker volume rm` on a missing
# volume and `docker rmi` on a missing image both fail quietly under `|| true`,
# and a teardown that prints four confident removal lines having removed
# nothing is the same defect as a gate that reports a measurement it never took.
#
# Images: it removes ONLY the ones this demo pulled, recorded in
# .vrd-pulled-images at pull time. golang:1.26.6-bookworm may well have been on
# this machine for someone else's work before the demo ran; removing it because
# the demo happened to use it would be reaching outside its own footprint.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VOLUMES=(vrd-gocache vrd-grype-db vrd-artifacts)
PULLED="${HERE}/.vrd-pulled-images"

# Containers first: everything runs with --rm, so a `vrd-` container surviving
# means one is still running or was killed mid-run. Either way it holds the
# volumes and must go before they can be removed.
leftover=$(docker ps -aq --filter "name=^vrd-" 2>/dev/null)
if [ -n "$leftover" ]; then
  # shellcheck disable=SC2086
  docker rm -f $leftover >/dev/null 2>&1
  echo "containers vrd-*: removed $(printf '%s\n' "$leftover" | grep -c .)"
else
  echo "containers vrd-*: none present"
fi

for v in "${VOLUMES[@]}"; do
  if docker volume inspect "$v" >/dev/null 2>&1; then
    if docker volume rm "$v" >/dev/null 2>&1; then
      echo "volume ${v}: removed"
    else
      echo "volume ${v}: PRESENT AND NOT REMOVED -- something still has it mounted"
    fi
  else
    echo "volume ${v}: not present"
  fi
done

if [ -s "$PULLED" ]; then
  while IFS= read -r img; do
    [ -n "$img" ] || continue
    if docker image inspect "$img" >/dev/null 2>&1; then
      docker rmi -f "$img" >/dev/null 2>&1
      echo "image ${img}: removed (this demo pulled it)"
    else
      echo "image ${img}: not present"
    fi
  done < "$PULLED"
  rm -f "$PULLED"
else
  echo "images: none recorded as pulled by this demo (nothing to remove)"
fi

if [ -d "${HERE}/build" ]; then
  rm -rf "${HERE}/build"
  echo "scratch build dir: removed"
else
  echo "scratch build dir: not present"
fi

# Verify, rather than assert. The check that matters is the one run AFTER the
# removals, on the machine's own state.
echo
echo "verification:"
echo "  docker ps -a  --filter name=^vrd-  : $(docker ps -aq --filter 'name=^vrd-' 2>/dev/null | grep -c . || true) container(s)"
echo "  docker volume ls --filter name=^vrd- : $(docker volume ls -q --filter 'name=^vrd-' 2>/dev/null | grep -c . || true) volume(s)"
echo "  ${HERE}/build                        : $([ -d "${HERE}/build" ] && echo present || echo absent)"
echo "done"
