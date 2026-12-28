#!/usr/bin/env bash
# Builds the archives of a release in dist/release: the program with its licenses, for each platform.
#
# usage: VERSION=1.2.3 scripts/build-release.sh

set -euo pipefail

VERSION="${VERSION:?VERSION must be set, e.g. VERSION=1.2.3 scripts/build-release.sh}"
OUT="dist/release"
LDFLAGS="-s -w -X $(go list -m)/internal/cli.Version=$VERSION"

rm -rf "$OUT"
mkdir -p "$OUT"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

for arch in amd64 arm64; do
  echo "building linux/$arch"
  export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
  rm -rf "${workdir:?}"/*
  go build -trimpath -ldflags "$LDFLAGS" -o "$workdir/packstation" ./cmd/packstation
  scripts/licenses.sh "$workdir/licenses"
  cp LICENSE "$workdir/"
  archive="packstation_${VERSION}_linux_$arch.tar.gz"
  tar -C "$workdir" --owner=0 --group=0 -czf "$OUT/$archive" packstation LICENSE licenses
  # Basename only, so `sha256sum -c` works wherever the archive is downloaded to.
  ( cd "$OUT" && sha256sum "$archive" > "$archive.sha256" )
done
ls -l "$OUT"
