#!/usr/bin/env bash
# Refuses a release version that is not the next patch, minor or major of the latest v* tag on the remote:
# no release reuses a tag, skips ahead, or goes back. The first release is 0.1.0.
#
# usage: VERSION=1.2.3 scripts/check-release-version.sh

set -euo pipefail

VERSION="${VERSION:?VERSION must be set, e.g. VERSION=1.2.3 scripts/check-release-version.sh}"
REPO_URL="${REPO_URL:-https://github.com/${GITHUB_REPOSITORY:-packstation/packstation}.git}"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release version $VERSION is not x.y.z" >&2; exit 1; }

# In a variable of its own, so that an error is not taken for a repository without tags.
tags="$(git ls-remote --tags --refs "$REPO_URL" 'v*')"
last="$(sed -n 's|.*refs/tags/v||p' <<<"$tags" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n1 || true)"
if [[ -z "$last" ]]; then
  [[ "$VERSION" == 0.1.0 ]] || { echo "the first release is 0.1.0, not $VERSION" >&2; exit 1; }
  exit 0
fi

IFS=. read -r major minor patch <<<"$last"
case "$VERSION" in
  "$major.$minor.$((patch + 1))" | "$major.$((minor + 1)).0" | "$((major + 1)).0.0") ;;
  *) echo "release version $VERSION does not follow the latest release v$last" >&2; exit 1 ;;
esac
