#!/bin/sh
# Copies the licenses of everything in the binary to a directory. Fails when a dependency has another kind of license
# than MIT, BSD, ISC or Apache 2.0. Runs in the build of the image too, so it needs only a POSIX shell.
#
# usage: scripts/licenses.sh DIRECTORY

set -eu

out=${1:?usage: scripts/licenses.sh DIRECTORY}
go=${GO:-go}
rm -rf "$out"
mkdir -p "$out/go"
cp "$($go env GOROOT)/LICENSE" "$out/go/LICENSE"

list=$(mktemp)
trap 'rm -f "$list"' EXIT
$go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/packstation | sort -u >"$list"

failed=
while read -r module source; do
  known=
  for file in "$source"/LICEN[CS]E* "$source"/COPYING* "$source"/NOTICE*; do
    [ -f "$file" ] || continue
    mkdir -p "$out/$module"
    cp "$file" "$out/$module/"
    case ${file##*/} in NOTICE*) continue ;; esac
    text=$(tr -s '[:space:]*/#' ' ' <"$file")
    if printf %s "$text" | grep -qiE 'GNU (Affero|Lesser|Library|General)|Mozilla Public|Eclipse Public|Server Side Public|Business Source|Commons Clause|Creative Commons'; then
      known=
      break
    fi
    if printf %s "$text" | grep -qE 'Permission is hereby granted, free of charge, to any person obtaining a copy|Redistribution and use in source and binary forms, with or without modification|Permission to use, copy, modify, and(/or)? distribute this software|Apache License,? Version 2\.0'; then
      known=yes
    fi
  done
  [ -n "$known" ] || { echo "$module: no license of a kind that is allowed: MIT, BSD, ISC or Apache 2.0" >&2; failed=yes; }
done <"$list"
[ -z "$failed" ] || exit 1

# Files that are part of the binary, but come from no module.
[ -d internal/ui/assets/fonts ] || exit 0
mkdir -p "$out/fonts" "$out/common-passwords"
cp internal/ui/assets/fonts/OFL-*.txt "$out/fonts/"
cp internal/local/common.LICENSE "$out/common-passwords/LICENSE"
