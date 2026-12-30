#!/usr/bin/env bash
# Prints the image that the Compose files use, so that each version is in one place: scripts/image.sh postgres
cd "$(dirname "$0")/../deploy/compose"
if [ "$1" = scanner-clamav ]; then sed -n 's/^x-scanner-clamav:.*{SCANNER_CLAMAV_IMAGE:-\(.*\)}$/\1/p' compose.worker.yaml; exit; fi
sed -n "s#^ *image: \(.*/$1:.*\)#\1#p" compose.*.yaml | sort -u
