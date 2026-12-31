#!/usr/bin/env bash
# Copies the guides of a release into website/versioned_docs. Each minor version has one copy, so v0.1.1 replaces the copy of v0.1.0.
# Stops if the copy has a correction that the release does not have. --force removes such corrections.
#
# usage: scripts/docs-version.sh [--force] TAG

set -euo pipefail
cd "$(dirname "$0")/.."

force=
[ "${1:-}" != --force ] || { force=1; shift; }
tag=${1:-}
[[ $tag =~ ^v([0-9]+\.[0-9]+)\.[0-9]+$ ]] || { echo "usage: scripts/docs-version.sh [--force] TAG, for example v0.1.0" >&2; exit 1; }
minor=${BASH_REMATCH[1]}
copy=website/versioned_docs/version-$minor
files=https://github.com/packstation/packstation/blob
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

# The guides of a tag. Their links to files outside docs/ lead to the new tag.
guides() { # TAG DIRECTORY
  mkdir "$2"
  git archive "$1:docs" | tar -x -C "$2"
  sed -i "s#](\.\./#]($files/$tag/#g" "$2"/*.md
}
guides "$tag" "$dir/new"

if [ -d "$copy" ] && [ -z "$force" ]; then
  # The links in the copy name its tag.
  old=$(grep -rhoE "$files/v[0-9.]+/" "$copy" | sort -u || true)
  [[ $old =~ ^$files/v[0-9.]+/$ ]] || { printf 'the links in %s have to lead to one release, not to:\n%s\n' "$copy" "$old" >&2; exit 1; }
  guides "$(basename "$old")" "$dir/old"
  cp -r "$copy" "$dir/copy"
  sed -i "s#$old#$files/$tag/#g" "$dir/copy"/*.md
  # A correction is in the release if adding it there changes nothing.
  lost=
  while read -r file; do
    for d in copy old new; do [ -e "$dir/$d/$file" ] || install -D /dev/null "$dir/$d/$file"; done
    git merge-file -q -p "$dir/copy/$file" "$dir/old/$file" "$dir/new/$file" >"$dir/merged" || true
    cmp -s "$dir/merged" "$dir/new/$file" && continue
    lost=1
    (cd "$dir" && diff -u "old/$file" "copy/$file") >&2 || true
  done < <(cd "$dir" && find copy old -type f | cut -d/ -f2- | sort -u)
  [ -z "$lost" ] || { echo "$tag does not have these corrections of $copy. To remove them, add --force." >&2; exit 1; }
  rm -r "$dir/new"; guides "$tag" "$dir/new" # without the empty files from above
fi

git show "$tag:website/sidebars.js" >"$dir/sidebars.mjs"
rm -rf "$copy"
mkdir -p "$copy" website/versioned_sidebars
cp -r "$dir/new/." "$copy"
node --input-type=module - "$dir/sidebars.mjs" "$minor" <<'EOF'
import fs from 'node:fs';
const [, , sidebars, minor] = process.argv;
const write = (file, value) => fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
write(`website/versioned_sidebars/version-${minor}-sidebars.json`, (await import(sidebars)).default);
const list = 'website/versions.json';
const versions = new Set(fs.existsSync(list) ? JSON.parse(fs.readFileSync(list, 'utf8')) : []).add(minor);
write(list, [...versions].sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))); // the newest first
EOF
echo "$copy has the guides of $tag"
