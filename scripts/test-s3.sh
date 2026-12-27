#!/usr/bin/env bash
# Runs the storage tests against an S3 server in a container.
# TestCreateLosesARace needs a server with conditional writes; the others must pass on every server.
# To test another server, set PACKSTATION_TEST_S3_ENDPOINT, _ACCESS_KEY, _SECRET_KEY and _REGION instead.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=docker.io/versity/versitygw:v1.12.0

if [ -z "${PACKSTATION_TEST_S3_ENDPOINT:-}" ]; then
  export PACKSTATION_TEST_S3_ACCESS_KEY=test PACKSTATION_TEST_S3_SECRET_KEY=only-for-tests PACKSTATION_TEST_S3_REGION=us-east-1
  id=$(podman run -d -p 127.0.0.1::7070 --memory 512m --tmpfs /data:size=300m \
    -e ROOT_ACCESS_KEY="$PACKSTATION_TEST_S3_ACCESS_KEY" -e ROOT_SECRET_KEY="$PACKSTATION_TEST_S3_SECRET_KEY" "$SERVER" posix /data)
  trap 'podman rm -f -t 1 "$id" >/dev/null' EXIT
  PACKSTATION_TEST_S3_ENDPOINT=http://$(podman port "$id" 7070/tcp)
  export PACKSTATION_TEST_S3_ENDPOINT
  tries=0
  until curl -s -m 1 -o /dev/null "$PACKSTATION_TEST_S3_ENDPOINT"; do
    [ $((tries += 1)) -le 40 ] || { podman logs "$id" >&2; echo "the S3 server does not answer" >&2; exit 1; }
    sleep 0.5
  done
fi
${GO:-go} test -count=1 "$@" ./internal/storage/s3/
