#!/usr/bin/env bash
# Builds and pushes the image of a release or a preview for amd64 and arm64. Only a release (x.y.z) becomes :latest.
#
# usage: VERSION=1.2.3 scripts/publish-image.sh

set -euo pipefail

VERSION="${VERSION:?VERSION must be set, e.g. VERSION=1.2.3 scripts/publish-image.sh}"
IMAGE="${IMAGE:-ghcr.io/packstation/packstation}"

tags=(-t "$IMAGE:$VERSION")
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && tags+=(-t "$IMAGE:latest")

META="$(mktemp)"
trap 'rm -f "$META"' EXIT

docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg VERSION="$VERSION" \
  -f Containerfile \
  "${tags[@]}" \
  --metadata-file "$META" \
  --push \
  .

DIGEST="$(jq -r '."containerimage.digest"' "$META")"
[[ "$DIGEST" == sha256:* ]] || { echo "no image digest in the build metadata" >&2; exit 1; }
echo "pushed $IMAGE:$VERSION at $DIGEST"
# The workflow attests this digest.
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "digest=$DIGEST" >> "$GITHUB_OUTPUT"
fi
