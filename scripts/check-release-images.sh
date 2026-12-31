#!/usr/bin/env bash
# Refuses a release while the deployment files name an image that only exists on the computer that built it, localhost/..., or one
# of our own images without its digest.
#
# usage: scripts/check-release-images.sh [DIRECTORY]

set -euo pipefail

dir=${1:-deploy}
[ -d "$dir" ] || { echo "$dir is not a directory" >&2; exit 1; }
if grep -rn 'localhost/' "$dir" >&2; then
  echo "publish these images first, and set their address on ghcr.io" >&2
  exit 1
elif [ $? != 1 ]; then # it could not read all files
  exit 1
fi
# Packstation itself is about to be released, so its digest does not exist yet.
if grep -rn 'ghcr\.io/packstation/' "$dir" | grep -vE 'ghcr\.io/packstation/(packstation:[0-9.]+|[a-z-]+:[0-9.]+@sha256:[0-9a-f]{64})([^@0-9a-f]|$)' >&2; then
  echo "these images need the digest of their release" >&2
  exit 1
fi
