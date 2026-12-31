#!/usr/bin/env bash
# Tests that a worker of the last release works with Central Packstation from this source, as docs/update.md promises:
#
#   1. A worker joins the last release. Then only Central Packstation is updated, and the worker still scans.
#   2. The same worker renews its certificate and still scans, without joining again.
#   3. Another worker of the last release joins the updated Central Packstation, and scans.
#
# The scanner is the example of https://github.com/packstation/scanner-base, because ClamAV needs 3 GB of memory. It is
# registered as clamav, because the policy of a new installation asks for that scanner.
# After a failure, the logs are in dist/old-worker.
set -euo pipefail
cd "$(dirname "$0")/.."
# It has fail, answers, token, register and allow_old_signatures.
# shellcheck source=scripts/deployment-checks.sh
. scripts/deployment-checks.sh

IMAGE=${IMAGE:?set it to the image to test}
POSTGRES=$(scripts/image.sh postgres)
DEX=ghcr.io/dexidp/dex:v2.46.1
SCANNER_BASE=3e6b04c252de8b7b6d899c804aae16af2b6bc75a # main on 2026-12-31
SCANNER=localhost/packstation-example-scanner:$SCANNER_BASE

name=packstation-old-worker-$$
logs=$PWD/dist/old-worker
dir=$(mktemp -d)
rm -rf "$logs"
mkdir -p "$logs"

save_logs() {
  local container
  for container in db dex scanner central worker-1 worker-2; do
    podman logs "$name-$container" >"$logs/$container.log" 2>&1 || true
  done
  echo "the logs of the containers are in dist/old-worker" >&2
  if [ -n "${CI:-}" ]; then # the files are gone with the runner
    tail -n 20 "$logs"/{central,worker-1,worker-2}.log >&2
  fi
}

cleanup() {
  status=$?
  trap '' TERM INT # a second Ctrl+C would leave containers behind
  [ "$status" = 0 ] || save_logs
  podman rm -f -v -t 1 --ignore "$name"-{worker-2,worker-1,central,scanner,dex,db} >/dev/null
  podman volume rm -f "$name"-{central,worker-1,worker-2} >/dev/null
  podman network rm -f "$name" >/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT

# Containers

start() { # name, then the options, the image and the command
  podman run -d --name "$name-$1" --network "$name" --network-alias "$1" "${@:2}" >/dev/null
}

wait_for() { # what, command
  local what=$1
  local end=$((SECONDS + 60))
  shift
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$end" ] || fail "after a minute: $what"
    sleep 0.5
  done
}

log_has() { # container, text
  podman logs "$name-$1" >"$dir/log" 2>&1
  grep -qF "$2" "$dir/log"
}

sql() { # query
  podman exec "$name-db" psql -At -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres packstation -c "$1"
}

# The last release

last_release() { # prints the version of the newest release that is part of this source
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then # on GitHub. It gets the commits, but not their files.
    git fetch -q --unshallow --tags --filter=tree:0 origin
  fi
  git describe --tags --abbrev=0 --match 'v[0-9]*' | sed 's/^v//'
}

# Central Packstation

central_options() {
  cat >"$dir/central.env" <<TEXT
PACKSTATION_LISTEN=:8080
PACKSTATION_INTERNAL_LISTEN=:9443
PACKSTATION_KEYS_DIR=/var/lib/packstation/keys
PACKSTATION_QUARANTINE_PATH=/var/lib/packstation/quarantine
PACKSTATION_RELEASE_PATH=/var/lib/packstation/release
PACKSTATION_UPLOADS_MIN_FREE_BYTES=0
PACKSTATION_DATABASE_URL=postgres://packstation:test@db/packstation?sslmode=disable
PACKSTATION_OIDC_ISSUER=$issuer
PACKSTATION_OIDC_ALLOW_HTTP=true
PACKSTATION_OIDC_API_AUDIENCES=packstation
TEXT
  central=(--memory 512m --env-file "$dir/central.env" -v "$name-central:/var/lib/packstation")
}

run_central() { # image, command. It ends with the command.
  podman run --rm --network "$name" "${central[@]}" "$@"
}

migrate() { # image
  local owner="postgres://packstation_owner:test@db/packstation?sslmode=disable"
  podman run --rm --network "$name" "${central[@]}" -e PACKSTATION_DATABASE_MIGRATION_URL="$owner" "$1" migrate
}

start_central() { # image
  start central "${central[@]}" -p 127.0.0.1::8080 "$1" serve
  url=http://$(podman port "$name-central" 8080/tcp)
  answers
}

update_central() { # image. The order is the one of docs/update.md.
  podman stop "$name-central" >/dev/null
  podman rm "$name-central" >/dev/null
  migrate "$1"
  start_central "$1"
}

# Workers

start_worker() { # name, image
  local id join_token
  read -r id join_token <<<"$(register "$1")"
  [ -n "$join_token" ] || fail "$1 cannot be registered"
  start "$1" --memory 256m -v "$name-$1:/var/lib/packstation" \
    -e PACKSTATION_WORKER_URL=https://central:9443 \
    -e PACKSTATION_WORKER_DIR=/var/lib/packstation \
    -e PACKSTATION_WORKER_JOIN_TOKEN="$join_token" \
    -e PACKSTATION_WORKER_SCANNERS=clamav=http://scanner:8000 \
    "$2" worker
}

joined() { # prints the names of the workers, once for each time that they joined
  sql "SELECT string_agg(details->>'name', ' ' ORDER BY seq) FROM audit_events WHERE action = 'component.join' AND result = 'ok'"
}

let_certificate_end_soon() { # worker that is stopped
  podman run --rm --network none --entrypoint /end-certificate \
    -v "$dir/end-certificate:/end-certificate:ro,z" \
    -v "$name-central:/central" \
    -v "$name-$1:/worker" \
    "$IMAGE" /central/keys/ca.pem /worker/component.json
}

# Files

api() { # path, then more arguments for curl
  curl -fsS -H "Authorization: Bearer $(token uma)" "$url/api/v1/$1" "${@:2}"
}

upload() { # content. It prints the ID.
  local id
  id=$(api submissions -H 'Content-Type: application/json' -d '{"filename": "file.txt"}' | jq -r .id)
  api "submissions/$id/content" -X PUT -H 'Content-Type: application/octet-stream' --data-binary "$1" >/dev/null
  echo "$id"
}

result() { # ID of an upload. It prints the state, the verdict, the version of the worker, and what was found.
  local state scan
  state=$(api "submissions/$1" | jq -r .state)
  scan=$(api "submissions/$1/inspections" | jq -r '.items[].evidence // empty | "\(.verdict) \(.adapter_version) \([.findings[].code] | join(","))"')
  echo "$state $scan"
}

expect() { # when, ID of an upload, result
  local found
  local end=$((SECONDS + 60))
  until found=$(result "$2") && [ "$found" = "$3" ]; do
    [ "$SECONDS" -lt "$end" ] || fail "$1: the result is \"$found\" and not \"$3\""
    sleep 0.5
  done
}

check_scans() { # when. Each file is another one, so that no result can be from an earlier scan.
  local clean infected
  # shellcheck disable=SC2016 # it has no variables
  local eicar='X5O!P%@AP[4\PZX54(P^)7CC)7}$' # in two parts, so that virus scanners leave this file alone
  # shellcheck disable=SC2016
  eicar+='EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  clean=$(upload "$1")
  infected=$(upload "$eicar $1")
  expect "$1, a clean file" "$clean" "PENDING_RELEASE CLEAN $release "
  expect "$1, the EICAR test file" "$infected" "REJECTED MALICIOUS $release EICAR test file"
  echo "ok    $1, a worker of $release scans a clean file and the EICAR test file"
}

# Preparation

release=$(last_release)
old_image=ghcr.io/packstation/packstation:$release
podman pull -q "$old_image" >/dev/null
podman image exists "$SCANNER" || podman build -q -t "$SCANNER" "https://github.com/packstation/scanner-base.git#$SCANNER_BASE:go" >/dev/null
CGO_ENABLED=0 ${GO:-go} build -o "$dir/end-certificate" ./test/end-certificate

issuer=http://dex:5556/dex
sed "s#^issuer: .*#issuer: $issuer#" scripts/dex.yaml >"$dir/dex.yaml"
chmod 755 "$dir" # Dex runs as another user
chmod 644 "$dir/dex.yaml"
central_options

podman network create "$name" >/dev/null
start db --memory 512m -e POSTGRES_PASSWORD=test "$POSTGRES" -c fsync=off
start dex --memory 256m -p 127.0.0.1::5556 -v "$dir/dex.yaml:/etc/dex/config.yaml:ro,z" "$DEX" dex serve /etc/dex/config.yaml
start scanner --memory 256m --read-only --cap-drop all "$SCANNER"
dex=http://$(podman port "$name-dex" 5556/tcp)/dex

# Over TCP: while the image sets itself up, the server listens on its socket only.
wait_for "the database does not start" podman exec "$name-db" pg_isready -q -h 127.0.0.1 -U postgres
podman exec -i "$name-db" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres <<'SQL'
CREATE ROLE packstation_owner LOGIN PASSWORD 'test';
CREATE ROLE packstation LOGIN PASSWORD 'test';
CREATE DATABASE packstation OWNER packstation_owner;
SQL

# 1. A worker joins the last release. Then only Central Packstation is updated.

migrate "$old_image"
run_central "$old_image" init --admin-group research/admins
run_central "$old_image" grant --role submitter --group research
allow_old_signatures # the example has none
start_central "$old_image"
start_worker worker-1 "$old_image"
check_scans "before the update"

update_central "$IMAGE"
check_scans "after the update"

# 2. The same worker renews its certificate.

podman stop "$name-worker-1" >/dev/null
let_certificate_end_soon worker-1
podman start "$name-worker-1" >/dev/null
wait_for "the worker does not renew its certificate" log_has worker-1 'msg="certificate renewed"'
check_scans "with a renewed certificate"

found=$(joined)
[ "$found" = worker-1 ] || fail "these workers have joined: $found"
echo "ok    the worker did not join again"

# 3. Another worker of the last release joins. The first one is stopped, so it cannot scan these files.

podman stop "$name-worker-1" >/dev/null
start_worker worker-2 "$old_image"
check_scans "after a new worker has joined"
