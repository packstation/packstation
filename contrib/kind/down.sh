#!/usr/bin/env bash
# Removes the cluster with all its data, the images that up.sh built and the files that it created.
. "$(dirname "$0")/lib.sh"
need kind "$ENGINE"
kind delete cluster --name "$CLUSTER" || die "kind could not delete the cluster"
if [ -f "$state/images" ]; then
  sort -u "$state/images" | while read -r image; do "$ENGINE" rmi "$image" >/dev/null 2>&1 || true; done
  "$ENGINE" rmi localhost/packstation:kind >/dev/null 2>&1 || true
fi
rm -rf "$state"
