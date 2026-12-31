#!/usr/bin/env bash
# Checks the image of scanner-clamav (https://github.com/packstation/scanner-clamav) that the files in deploy use: everybody can
# pull it, it has this digest, and its release was tested with the ClamAV image in deploy.
set -euo pipefail
cd "$(dirname "$0")/.."
unset SCANNER_CLAMAV_IMAGE # the one in deploy, not another one from make

fail() { echo "scanner-clamav: $*" >&2; exit 1; }
image=$(scripts/image.sh scanner-clamav)
[[ $image =~ ^ghcr\.io/(packstation/scanner-clamav):([0-9]+\.[0-9]+\.[0-9]+)@(sha256:[0-9a-f]{64})$ ]] || fail "$image is not a release with its digest"
name=${BASH_REMATCH[1]} version=${BASH_REMATCH[2]} digest=${BASH_REMATCH[3]}

# Without an account, as on the computer of a user. A new package is private until somebody changes that on GitHub.
token=$(curl -fsS --retry 3 "https://ghcr.io/token?scope=repository:$name:pull" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p') || fail "$image does not exist, or is not public"
found=$(curl -fsSI --retry 3 -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.index.v1+json' "https://ghcr.io/v2/$name/manifests/$version" |
  tr -d '\r' | sed -n 's/^docker-content-digest: //Ip') || fail "$name has no version $version"
[ "$found" = "$digest" ] || fail "version $version has the digest $found, but deploy uses $digest"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
git init -q "$dir"
git -C "$dir" fetch -q --depth 1 https://github.com/packstation/scanner-clamav "refs/tags/v$version"
tested=$(git -C "$dir" show FETCH_HEAD:clamav/Containerfile | sed -n 's/^FROM //p')
used=$(scripts/image.sh clamav)
[ -n "$tested" ] && [ "$tested" = "$used" ] || fail "version $version was tested with $tested, but deploy uses $used"
echo "ok    scanner-clamav $version was tested with $used"
