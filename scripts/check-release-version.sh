#!/usr/bin/env bash
# Refuses a release version that is not the next patch, minor or major of the latest v* tag on the remote:
# no release reuses a tag, skips ahead, or goes back. The first release is 0.1.0.
# The latest release and its branch, if it has one, have to be in the history of the commit, so that no release loses a fix.
# That needs a clone with its history and tags. On a branch release/X.Y, only X.Y.z is allowed.
#
# usage: VERSION=1.2.3 scripts/check-release-version.sh

set -euo pipefail

VERSION="${VERSION:?VERSION must be set, e.g. VERSION=1.2.3 scripts/check-release-version.sh}"
REPO_URL="${REPO_URL:-https://github.com/${GITHUB_REPOSITORY:-packstation/packstation}.git}"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release version $VERSION is not x.y.z" >&2; exit 1; }
branch="${GITHUB_REF_NAME:-HEAD}"
if [[ "$branch" == release/* && "$branch" != "release/${VERSION%.*}" ]]; then
  echo "$branch only releases ${branch#release/}.z, not $VERSION. A feature is released from main" >&2
  exit 1
fi

# In a variable of its own, so that an error is not taken for a repository without tags.
tags="$(git ls-remote --tags --refs "$REPO_URL" 'v*')"
last="$(sed -n 's|.*refs/tags/v||p' <<<"$tags" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n1 || true)"
if [[ -z "$last" ]]; then
  [[ "$VERSION" == 0.1.0 ]] || { echo "the first release is 0.1.0, not $VERSION" >&2; exit 1; }
  exit 0
fi

IFS=. read -r major minor patch <<<"$last"
own="release/$major.$minor"
if ! git merge-base --is-ancestor "v$last" HEAD; then
  echo "the latest release v$last is not in the history of $branch" >&2
  if [[ "$branch" == release/* ]]; then
    echo "Only the latest release gets fixes. If v$last belongs to $branch or is older, merge its tag into $branch first" >&2
  else
    echo "Merge $own back first, with a merge commit" >&2
  fi
  exit 1
fi
# A fix that is merged there, but not released yet. Without the commit in this clone, git fails too.
tip="$(git ls-remote "$REPO_URL" "refs/heads/$own")"
if [[ -n "$tip" && "$branch" != "$own" ]] && ! git merge-base --is-ancestor "${tip%%[[:space:]]*}" HEAD; then
  echo "$own has commits that are not in the history of $branch. Merge it back first, with a merge commit" >&2
  exit 1
fi
case "$VERSION" in
  "$major.$minor.$((patch + 1))" | "$major.$((minor + 1)).0" | "$((major + 1)).0.0") ;;
  *) echo "release version $VERSION does not follow the latest release v$last" >&2; exit 1 ;;
esac
