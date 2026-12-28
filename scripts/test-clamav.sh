#!/usr/bin/env bash
# Runs the scanner tests against a real ClamAV daemon in a container. It uses about 1.5 GB of memory.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=docker.io/clamav/clamav:1.5.5 # the tag comes with signatures

id=
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null' EXIT
trap 'exit 1' TERM INT
id=$(podman run -d -p 127.0.0.1::3310 --memory 2g -v "$PWD/scripts/clamd.conf:/etc/clamav/clamd.conf:ro,z" \
  -v "$PWD/deploy/packstation.ldb:/var/lib/clamav/packstation.ldb:ro,z" -v "$PWD/deploy/packstation.yar:/var/lib/clamav/packstation.yar:ro,z" -v "$PWD/scripts/test.ndb:/var/lib/clamav/test.ndb:ro,z" \
  --entrypoint clamd "$SERVER" --config-file=/etc/clamav/clamd.conf)
address=$(podman port "$id" 3310/tcp)
tries=0
until [ "$( (printf 'zPING\0'; sleep 0.2) | timeout 2 nc "${address%:*}" "${address##*:}" 2>/dev/null | tr -d '\0')" = PONG ]; do
  [ $((tries += 1)) -le 90 ] || { podman logs "$id" >&2; echo "ClamAV does not start" >&2; exit 1; }
  sleep 1
done
PACKSTATION_TEST_CLAMAV="tcp://$address" ${GO:-go} test -count=1 -run TestRealDaemon -v "$@" ./internal/clamav/
