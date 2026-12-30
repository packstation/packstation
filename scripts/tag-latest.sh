#!/usr/bin/env bash
# Points :latest to the image of a release, without a new build. Refuses a release that is not the latest one on GitHub, so
# that a late second run cannot set :latest back. It can run again.
#
# usage: VERSION=1.2.3 DIGEST=sha256:... scripts/tag-latest.sh

set -euo pipefail

VERSION="${VERSION:?VERSION must be set, e.g. VERSION=1.2.3 DIGEST=sha256:... scripts/tag-latest.sh}"
DIGEST="${DIGEST:?DIGEST must be set to the digest of the image}"
IMAGE="${IMAGE:-ghcr.io/packstation/packstation}"

[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "$DIGEST is not a digest" >&2; exit 1; }
latest="$(gh release view --json tagName --jq .tagName)"
[[ "$latest" == "v$VERSION" ]] || { echo "the latest release is $latest, not v$VERSION" >&2; exit 1; }

docker buildx imagetools create -t "$IMAGE:latest" "$IMAGE@$DIGEST"
found="$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{.Manifest.Digest}}')"
[[ "$found" == "$DIGEST" ]] || { echo "$IMAGE:latest is $found, not $DIGEST" >&2; exit 1; }
echo "$IMAGE:latest is $VERSION at $DIGEST"
