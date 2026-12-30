#!/usr/bin/env bash
# The image of scanner-clamav (https://github.com/packstation/scanner-clamav) that the files in deploy use. It has no release
# yet, so the tag is a commit, and this builds the image from it. ENGINE is podman or docker.
#   scripts/scanner-clamav.sh          build it, if it is not on this computer or was built from a directory
#   scripts/scanner-clamav.sh check    check that this commit was tested with the ClamAV image that the files in deploy use
#   SCANNER_CLAMAV_DIR=../scanner-clamav scripts/scanner-clamav.sh    build it from a directory, to change both together
set -euo pipefail
cd "$(dirname "$0")/.."

ENGINE=${ENGINE:-podman}
image=$(scripts/image.sh scanner-clamav)
commit=${image##*:}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
get() { # git compares the content with the commit
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 https://github.com/packstation/scanner-clamav "$commit"
  git -C "$dir" checkout -q FETCH_HEAD
}
build() { "$ENGINE" build -q --build-arg VERSION="$1" --label packstation.version="$1" -t "$image" -f "$2/Containerfile" "$2" >/dev/null && echo "built $image"; }

if [ "${1:-}" = check ]; then
  get
  tested=$(sed -n 's/^FROM //p' "$dir/clamav/Containerfile")
  used=$(scripts/image.sh clamav)
  [ -n "$tested" ] && [ "$tested" = "$used" ] || { echo "scanner-clamav was tested with $tested, but deploy uses $used" >&2; exit 1; }
  echo "ok    scanner-clamav ${commit:0:12} was tested with $used"
elif [ -n "${SCANNER_CLAMAV_DIR:-}" ]; then
  build local "$SCANNER_CLAMAV_DIR"
elif ! version=$("$ENGINE" image inspect "$image" --format '{{index .Config.Labels "packstation.version"}}' 2>/dev/null) || [ "$version" = local ]; then # local: built from a directory
  get
  build "${commit:0:12}" "$dir"
fi
