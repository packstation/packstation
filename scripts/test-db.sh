#!/usr/bin/env bash
# Runs the tests that need PostgreSQL against a server in a container.
# To use another server, set PACKSTATION_TEST_DATABASE_URL to the URL of a superuser. Every test makes its own
# database and users there and removes them afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=docker.io/library/postgres:17.11-alpine

id=
out=$(mktemp -d)
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null; rm -rf "$out"' EXIT
trap 'exit 1' TERM INT

if [ -z "${PACKSTATION_TEST_DATABASE_URL:-}" ]; then
  # Nothing has to survive, so do not wait for the disk.
  id=$(podman run -d -p 127.0.0.1::5432 --memory 1g --tmpfs /var/lib/postgresql/data:size=800m \
    -e POSTGRES_PASSWORD=only-for-tests "$SERVER" -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300)
  tries=0
  # Over TCP: while the image sets itself up, the server listens on its socket only.
  until podman exec "$id" pg_isready -q -h 127.0.0.1 -U postgres; do
    [ $((tries += 1)) -le 60 ] || { podman logs "$id" >&2; echo "PostgreSQL does not start" >&2; exit 1; }
    sleep 0.5
  done
  export PACKSTATION_TEST_DATABASE_URL="postgres://postgres:only-for-tests@$(podman port "$id" 5432/tcp)/postgres?sslmode=disable"
fi
if [ -n "${PKG:-}" ]; then
  # shellcheck disable=SC2086 # several packages
  ${GO:-go} test -count=1 "$@" $PKG
  exit
fi

# All packages with such tests. The one with the most tests runs in parts at the same time.
parts=4
mapfile -t packages < <(grep -rl --include='*_test.go' 'internal/database/dbtest"' internal test | xargs -n1 dirname | sort -u | grep -vx internal/server | sed 's#^#./#')
${GO:-go} test -c "$@" -o "$out/server" ./internal/server
cd internal/server
"$out/server" -test.list . | grep '^Test' >"$out/names"
running=()
for ((i = 0; i < parts; i++)); do
  names=$(awk -v i="$i" -v n="$parts" 'NR % n == i' "$out/names" | paste -sd'|')
  "$out/server" -test.count=1 -test.timeout=15m -test.run "^($names)\$" >"$out/part$i" 2>&1 &
  running+=($!)
done
cd ../..
failed=0
${GO:-go} test -count=1 "$@" "${packages[@]}" || failed=1
for ((i = 0; i < parts; i++)); do
  wait "${running[i]}" && result=ok || { result=FAIL; failed=1; cat "$out/part$i"; }
  echo "$result  ./internal/server, part $((i + 1)) of $parts"
done
exit "$failed"
