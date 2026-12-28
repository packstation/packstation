#!/usr/bin/env bash
# Prints the image that the Compose files use, so that each version is in one place: scripts/image.sh postgres
sed -n "s#^ *image: \(.*/$1:.*\)#\1#p" "$(dirname "$0")"/../deploy/compose/compose.*.yaml | sort -u
