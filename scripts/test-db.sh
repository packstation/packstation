#!/usr/bin/env bash
# Runs the tests that need PostgreSQL against a server in a container.
# To use another server, set PACKSTATION_TEST_DATABASE_URL to the URL of a superuser. Every test makes its own
# database and users there and removes them afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=docker.io/library/postgres:17.11-alpine

if [ -z "${PACKSTATION_TEST_DATABASE_URL:-}" ]; then
  # Nothing has to survive, so do not wait for the disk.
  id=$(podman run -d -p 127.0.0.1::5432 --memory 512m --tmpfs /var/lib/postgresql/data:size=400m \
    -e POSTGRES_PASSWORD=only-for-tests "$SERVER" -c fsync=off -c synchronous_commit=off -c full_page_writes=off)
  trap 'podman rm -f -v -t 1 "$id" >/dev/null' EXIT
  tries=0
  # Over TCP: while the image sets itself up, the server listens on its socket only.
  until podman exec "$id" pg_isready -q -h 127.0.0.1 -U postgres; do
    [ $((tries += 1)) -le 60 ] || { podman logs "$id" >&2; echo "PostgreSQL does not start" >&2; exit 1; }
    sleep 0.5
  done
  export PACKSTATION_TEST_DATABASE_URL="postgres://postgres:only-for-tests@$(podman port "$id" 5432/tcp)/postgres?sslmode=disable"
fi
${GO:-go} test -count=1 "$@" ${PKG:-./internal/database/ ./internal/audit/ ./internal/workflow/ ./internal/access/ ./internal/policy/ ./internal/queue/ ./internal/submission/ ./internal/server/ ./internal/ui/ ./internal/cli/ ./test/acceptance/}
