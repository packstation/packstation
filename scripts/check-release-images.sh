#!/usr/bin/env bash
# Refuses a release while the deployment files name an image that only exists on the computer that built it: localhost/...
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
