#!/usr/bin/env bash
# Tests the scripts of a release: the next version, the check of a version, the licenses, the archives and the copy of the guides.
# Publishes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

root=$PWD
dir=$(mktemp -d)
trap 'chmod -R u+w "$dir"; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

(cd .github/release && npm ci --ignore-scripts --no-audit --no-fund --silent)

# A repository with one commit for each message, after the tag in the first argument.
after() {
  local tag=$1; shift
  rm -rf "$dir/repo"
  git init -q -b main "$dir/repo"
  commit "chore: start"
  [ -z "$tag" ] || git -C "$dir/repo" tag "$tag"
  for message; do commit "$message"; done
}
commit() {
  git -C "$dir/repo" -c user.name=test -c user.email=test@example.org -c commit.gpgsign=false commit -q --allow-empty -m "$1"
}
next() { # WANTED: the version that the commits lead to, or nothing
  local wanted=$1 found
  : >"$dir/output"
  (cd "$dir/repo" && GITHUB_OUTPUT="$dir/output" STABLE="${STABLE:-false}" node "$root/.github/release/next.mjs") >"$dir/log" 2>&1 ||
    { cat "$dir/log" >&2; fail "next.mjs"; }
  found=$(sed -n 's/^version=//p' "$dir/output")
  [ "$found" = "$wanted" ] || fail "next version is '$found', not '$wanted', after: $(git -C "$dir/repo" log --format=%s | paste -sd';')"
}

after "" "feat: a"; next 0.1.0
after v0.1.0 "docs: a" "test: b"; next ""
after v0.1.0 "fix: a"; next 0.1.1
after v0.1.9 "fix: a" "feat(ui): b"; next 0.2.0
after v0.1.0 "feat(api)!: a"; next 0.2.0
after v0.1.0 $'fix: a\n\nBREAKING CHANGE: b'; next 0.2.0
after v0.9.0 "feat: a"; next 0.10.0
after v1.2.3 "fix: a"; next 1.2.4
after v1.2.3 "feat: a"; next 1.3.0
after v1.2.3 "feat(api)!: a"; next 2.0.0
after v1.2.3 "chore!: a"; next 2.0.0
after v1.2.3 $'fix: a\n\nBREAKING CHANGE: b'; next 2.0.0
after v0.4.2 "docs: a"; STABLE=true next 1.0.0
after v1.2.3 "fix: a"; STABLE=true next 1.2.4
after v0.9.0 "feat: a"; git -C "$dir/repo" tag v0.10.0; commit "fix: b"; next 0.10.1
after v0.1.0 "feat: a"; git -C "$dir/repo" tag v9.0.0-test; next 0.2.0
# Two folders with versions of their own, for other repositories that use next.mjs. The tags of b start with the prefix of a too.
after v0.1.0; git -C "$dir/repo" tag a-0.1.0; git -C "$dir/repo" tag a-b-0.4.0
mkdir "$dir/repo/a" "$dir/repo/b"; touch "$dir/repo/a/1"; git -C "$dir/repo" add .; commit "fix: a"
TAG_PREFIX=a- FOLDER=a next 0.1.1; TAG_PREFIX=a-b- FOLDER=b next ""
echo "ok: the next version follows from the commits"

# BRANCH is the one that is released, in the repository of the test.
checked() { (cd "$dir/repo" && REPO_URL="${REMOTE:-$dir/repo}" GITHUB_REF_NAME="${BRANCH:-main}" VERSION=$1 "$root/scripts/check-release-version.sh") >"$dir/log" 2>&1; }
accepts() { for v; do checked "$v" || fail "version $v is refused on ${BRANCH:-main}: $(cat "$dir/log")"; done; }
refuses() { for v; do ! checked "$v" || fail "version $v is accepted on ${BRANCH:-main}"; done; }
says() { grep -qF "$1" "$dir/log" || fail "the message does not say '$1': $(cat "$dir/log")"; }
after ""; accepts 0.1.0; refuses 1.0.0 0.0.1 0.2.0
after v0.9.2; git -C "$dir/repo" tag v0.10.0; git -C "$dir/repo" tag v9.0.0-test
accepts 0.10.1 0.11.0 1.0.0
refuses 0.10.0 0.9.3 0.10.2 0.12.0 2.0.0 1.0.1 v0.10.1 0.10.1-rc1 "" '0.10.1 x' $'0.10.1\nx'
REMOTE=$dir/away refuses 0.10.1
echo "ok: a version that does not follow the last release is refused"

after v0.1.0
BRANCH=release/0.1 accepts 0.1.1
BRANCH=release/0.1 refuses 0.2.0 1.0.0; says "release/0.1 only releases 0.1.z"
BRANCH=release/0.2 accepts 0.2.0
for BRANCH in release/0.2 release/0 release/0.1.1 'release/*' 'release/0.*' release/ release/a; do refuses 0.1.1; done; unset BRANCH
echo "ok: a release branch only releases its own versions"

# main goes on while release/0.1 gets a fix.
git -C "$dir/repo" switch -q --detach; commit "fix: a"; git -C "$dir/repo" tag v0.1.1
git -C "$dir/repo" switch -q main; commit "feat: b"
refuses 0.2.0 # also if the branch is deleted
git -C "$dir/repo" branch release/0.1 v0.1.1
merge() { git -C "$dir/repo" -c user.name=test -c user.email=test@example.org -c commit.gpgsign=false merge -q --no-ff -m "chore: merge $1" "$1"; }
refuses 0.2.0; says "v0.1.1 is not in the history of main"; says "Merge release/0.1 back first, with a merge commit"
BRANCH=release/0.2 refuses 0.2.0; says "merge its tag into release/0.2 first"
merge release/0.1; next 0.2.0; accepts 0.2.0
# A fix that is on release/0.1, but not released yet.
git -C "$dir/repo" switch -q release/0.1; commit "fix: c"; next 0.1.2; BRANCH=release/0.1 accepts 0.1.2
git -C "$dir/repo" switch -q main; refuses 0.2.0; says "release/0.1 has commits that are not in the history of main"
BRANCH=release/0.2 refuses 0.2.0
# Somebody adds a commit to release/0.1 while its release runs.
git -C "$dir/repo" switch -q --detach release/0.1~1; BRANCH=release/0.1 accepts 0.1.2; git -C "$dir/repo" switch -q main
merge release/0.1; accepts 0.2.0
# After 0.2.0, nothing on release/0.1 counts any more.
git -C "$dir/repo" tag v0.2.0; git -C "$dir/repo" switch -q release/0.1; commit "fix: d"
next 0.1.2; BRANCH=release/0.1 refuses 0.1.2; says "Only the latest release gets fixes"
git -C "$dir/repo" switch -q main; commit "fix: e"; next 0.2.1; accepts 0.2.1
echo "ok: a release without the last one in its history, or without a fix of its branch, is refused"

images() { scripts/check-release-images.sh "$dir/deploy" >"$dir/log" 2>&1; }
mkdir -p "$dir/deploy/compose"
own=ghcr.io/packstation/a:0.1.0 digest=sha256:$(printf '%064d' 1)
echo "image: \${A:-$own@$digest}" >"$dir/deploy/compose/a.yaml"
printf '%s\n' 'publicUrl: https://localhost:8443' 'image: ghcr.io/packstation/packstation:0.1.0' >"$dir/deploy/b.yaml"
images || fail "published images are refused: $(cat "$dir/log")"
echo 'image: ${A:-localhost/a:1}' >"$dir/deploy/compose/a.yaml"
! images || fail "an image from localhost is accepted"
grep -q 'compose/a.yaml:1:.*localhost/a:1' "$dir/log" || fail "the message does not name the image: $(cat "$dir/log")"
for wrong in "$own" "$own@sha256:SET-ON-RELEASE-DAY" "$own@${digest%1}" "${own}@${digest}0" "${own%:*}:latest" ghcr.io/packstation/packstation:latest; do
  echo "image: \${A:-$wrong}" >"$dir/deploy/compose/a.yaml"
  ! images || fail "$wrong is accepted"
done
mv "$dir/deploy" "$dir/away"; ! images || fail "a missing directory is accepted"
job() { sed -n "/^  $1:/,/^  [a-z]*:/p" .github/workflows/release.yml; }
job images | grep -q 'run: scripts/check-release-images.sh$' || fail "a release does not check the images"
job images | grep -qxF "    if: github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/release/')" || fail "a release does not run on main and release/* only"
# The history is needed to see whether the last release is in it.
for job in binaries image publish; do
  job $job | grep -q 'run: scripts/check-release-version.sh$' && job $job | grep -q 'fetch-depth: 0$' || fail "the job $job does not check the version"
done
echo "ok: a release with an image that is not published is refused"

job checks | grep -q 'needs: images$' && job checks | grep -q 'uses: $/.github/workflows/on-demand.yml$' && job version | grep -q 'needs: checks$' || fail "a release does not need all checks"
for workflow in on-demand codeql; do
  grep -A1 '^  pull_request:$' .github/workflows/$workflow.yml | grep -qxF '    branches: [main, "release/*"]' || fail "$workflow.yml does not check a pull request to a release branch"
done
echo "ok: a release needs all checks"

# gh and docker as far as tag-latest.sh uses them. $dir/pushed has the calls that change the registry.
mkdir "$dir/bin"
cat >"$dir/bin/gh" <<'EOF'
#!/bin/sh
[ -n "$LATEST" ] && echo "$LATEST"
EOF
cat >"$dir/bin/docker" <<'EOF'
#!/bin/sh
case "$3" in inspect) echo "$FOUND" ;; *) echo "$*" >>"$PUSHED" ;; esac
EOF
chmod +x "$dir/bin/gh" "$dir/bin/docker"
digest=sha256:$(printf '%064d' 1) other=sha256:$(printf '%064d' 2)
tag() { # LATEST RELEASE, DIGEST, DIGEST OF :latest AFTERWARDS
  : >"$dir/pushed"
  PATH="$dir/bin:$PATH" LATEST=$1 DIGEST=$2 FOUND=$3 PUSHED=$dir/pushed IMAGE=example.org/a VERSION=0.2.0 scripts/tag-latest.sh >"$dir/log" 2>&1
}
tag v0.2.0 $digest $digest || fail "the latest release does not become :latest: $(cat "$dir/log")"
[ "$(cat "$dir/pushed")" = "buildx imagetools create -t example.org/a:latest example.org/a@$digest" ] || fail "unexpected: $(cat "$dir/pushed")"
! tag v0.2.0 $digest $other || fail "another image as :latest is accepted"
for latest in v0.3.0 ""; do ! tag "$latest" $digest $digest && [ ! -s "$dir/pushed" ] || fail "0.2.0 becomes :latest although the latest release is '$latest'"; done
for wrong in "" latest sha256:1; do ! tag v0.2.0 "$wrong" "$wrong" && [ ! -s "$dir/pushed" ] || fail "the digest '$wrong' is accepted"; done
! grep -q latest <(grep -v '^#' scripts/publish-image.sh) || fail "the image is :latest before its release is published"
echo "ok: only the image of the latest release becomes :latest"

# A program with one dependency that has the license in the first argument.
licensed() {
  rm -rf "$dir/app"; mkdir -p "$dir/app/dep" "$dir/app/cmd/packstation"
  printf 'module example.org/app\ngo 1.27\nrequire example.org/dep v1.0.0\nreplace example.org/dep => ./dep\n' >"$dir/app/go.mod"
  printf 'module example.org/dep\ngo 1.27\n' >"$dir/app/dep/go.mod"
  echo 'package dep' >"$dir/app/dep/dep.go"
  printf 'package main\n\nimport _ "example.org/dep"\n\nfunc main() {}\n' >"$dir/app/cmd/packstation/main.go"
  [ -z "$1" ] || printf '%s\n' "$1" >"$dir/app/dep/LICENSE"
}
licenses() { (cd "$dir/app" && GOFLAGS=-mod=mod GOWORK=off sh "$root/scripts/licenses.sh" "$dir/licenses") >"$dir/log" 2>&1; }
mit='Permission is hereby granted, free of charge, to any person obtaining a copy'
licensed "$mit"; licenses || fail "a dependency with the MIT License is refused: $(cat "$dir/log")"
grep -q "$mit" "$dir/licenses/example.org/dep/LICENSE" || fail "the license of the dependency is missing"
for text in "" "All rights reserved." "GNU GENERAL PUBLIC LICENSE" "Mozilla Public License Version 2.0" "$mit"$'\nMozilla Public License' "$mit"$'\nGNU AFFERO GENERAL PUBLIC LICENSE' "$mit"$'\nGNU Lesser General Public License' "$mit"$'\nCommons Clause'; do
  licensed "$text"
  ! licenses || fail "a dependency with this license is accepted: $text"
  grep -q 'example.org/dep' "$dir/log" || fail "the message does not name the dependency: $(cat "$dir/log")"
done
echo "ok: a dependency with another kind of license is refused"

# A copy of the guides: a repository with the script and two releases of its own.
after ""
mkdir -p "$dir/repo/scripts" "$dir/repo/docs" "$dir/repo/website"
cp scripts/docs-version.sh "$dir/repo/scripts/"
echo "export default { docs: ['a'] };" >"$dir/repo/website/sidebars.js"
guides() { # VERSION, TEXT AT THE START
  printf '%s\n' "$2" b c d e "image:$1" f g h i "[code](../go.mod)" >"$dir/repo/docs/a.md"
  git -C "$dir/repo" add .; commit "docs: $1"; git -C "$dir/repo" tag "v$1"
}
copied() { "$dir/repo/scripts/docs-version.sh" "$@" >"$dir/log" 2>&1; }
copy=$dir/repo/website/versioned_docs/version-0.1/a.md
guides 0.1.0 wrong; copied v0.1.0 || fail "the guides are not copied: $(cat "$dir/log")"
grep -q '](https://github.com/packstation/packstation/blob/v0.1.0/go.mod)' "$copy" || fail "a link does not lead to the release: $(cat "$copy")"
guides 0.1.1 wrong; copied v0.1.1 && grep -q image:0.1.1 "$copy" && grep -q blob/v0.1.1/ "$copy" || fail "0.1.1 does not replace 0.1.0: $(cat "$dir/log")"
sed -i s/wrong/right/ "$copy"
guides 0.1.2 wrong; ! copied v0.1.2 && grep -q right "$copy" && grep -q '^+right' "$dir/log" || fail "a correction is lost: $(cat "$dir/log")"
guides 0.1.3 right; copied v0.1.3 && grep -q image:0.1.3 "$copy" || fail "a correction that the release has is refused: $(cat "$dir/log")"
echo new >"${copy%a.md}b.md"; ! copied v0.1.3 && [ -e "${copy%a.md}b.md" ] || fail "a new page in the copy is lost"
copied --force v0.1.3 && [ ! -e "${copy%a.md}b.md" ] || fail "--force keeps a correction: $(cat "$dir/log")"
guides 0.10.0 right; copied v0.10.0; guides 0.2.0 right; copied v0.2.0
[ "$(tr -d ' \n' <"$dir/repo/website/versions.json")" = '["0.10","0.2","0.1"]' ] || fail "the versions are not in order: $(cat "$dir/repo/website/versions.json")"
for wrong in "" 0.1.0 v0.1 main v9.9.9; do ! copied "$wrong" || fail "the tag '$wrong' is accepted"; done
echo "ok: the guides of a release are copied, and no correction is lost"

# ghcr.io links the image to this repository.
grep -q 'org.opencontainers.image.source="https://github.com/packstation/packstation"' Containerfile || fail "the image names another repository"
echo "ok: the image names this repository"

VERSION=0.1.0 scripts/build-release.sh >"$dir/log" 2>&1 || { cat "$dir/log" >&2; fail "build-release.sh"; }
for arch in amd64 arm64; do
  archive=packstation_0.1.0_linux_$arch.tar.gz
  (cd dist/release && sha256sum -c --quiet "$archive.sha256") || fail "checksum of $archive"
  mkdir "$dir/$arch"; tar -C "$dir/$arch" -xzf "dist/release/$archive"
  cmp -s LICENSE "$dir/$arch/LICENSE" || fail "LICENSE is missing in $archive"
  for file in go/LICENSE github.com/spf13/cobra/LICENSE.txt github.com/minio/minio-go/v7/NOTICE fonts/OFL-Inter.txt fonts/OFL-GeistMono.txt common-passwords/LICENSE; do
    [ -s "$dir/$arch/licenses/$file" ] || fail "$file is missing in $archive"
  done
done
case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
[[ "$("$dir/$arch/packstation" version)" == *0.1.0* ]] || fail "the binary does not have the version"
echo "ok: the archives contain the program and all licenses"

for file in openapi scanner; do
  changed="$(diff "api/$file.yaml" "dist/release/$file.yaml" | grep '^>' || true)"
  [ "$changed" = ">   version: 0.1.0" ] || fail "$file.yaml of the release differs in more than its version: $changed"
done
echo "ok: the API files have the version"
