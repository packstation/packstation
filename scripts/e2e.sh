#!/usr/bin/env bash
# Runs the container image with a worker, ClamAV, PostgreSQL, an S3 server and an identity provider, and tests all of
# them together. Everything has names and ports of its own, so other instances can run at the same time.
# After a failure, the logs are in dist/e2e.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=${IMAGE:?set it to the image to test}
POSTGRES=$(scripts/image.sh postgres)
DEX=ghcr.io/dexidp/dex:v2.46.1
S3=docker.io/versity/versitygw:v1.12.0
CLAMAV=$(scripts/image.sh clamav) # the tag comes with signatures
SCANNER=$(scripts/image.sh scanner-clamav)

name=packstation-e2e-$$
logs=$PWD/dist/e2e
dir=$(mktemp -d)
rm -rf "$logs"
mkdir -p "$logs"

cleanup() {
  status=$?
  trap '' TERM INT # a second Ctrl+C would leave containers behind
  for c in db dex s3 clamav central worker; do
    podman logs "$name-$c" >"$logs/$c.log" 2>&1 || true
    [ "$status" = 0 ] || podman inspect "$name-$c" --format "$c: {{.State.Status}}, exit code {{.State.ExitCode}}, killed for memory: {{.State.OOMKilled}}" >&2 || true
  done
  [ "$status" = 0 ] || for c in worker clamav central; do
    echo "--- the end of $c.log"
    tail -n 15 "$logs/$c.log"
  done >&2
  podman rm -f -v -t 1 --ignore "$name"-{worker,central,clamav,s3,dex,db} >/dev/null
  podman volume rm -f "$name-keys" "$name-worker" "$name-scanner" >/dev/null
  podman network rm -f "$name-scan" "$name-data" >/dev/null
  rm -rf "$dir"
  [ "$status" = 0 ] || echo "all logs of the containers are in dist/e2e" >&2
}
trap cleanup EXIT
trap 'exit 1' TERM INT

${GO:-go} test -c -o "$dir/e2e.test" ./test/e2e & # while the containers start
compiling=$!

wait_for() { # container, command
  local c=$1 tries=0
  shift
  until "$@" >/dev/null 2>&1; do
    [ $((tries += 1)) -le 120 ] || { podman logs --tail 20 "$name-$c" >&2; echo "$c does not start" >&2; exit 1; }
    sleep 0.5
  done
}

# The worker and ClamAV reach Central Packstation and each other, but neither the database, the files nor the internet.
podman network create "$name-data" >/dev/null
podman network create --internal "$name-scan" >/dev/null

issuer=http://dex:5556/dex
sed "s#^issuer: .*#issuer: $issuer#" scripts/dex.yaml >"$dir/dex.yaml"
chmod 755 "$dir" && chmod 644 "$dir/dex.yaml" # Dex runs as another user

start() { podman run -d --name "$name-$1" --network-alias "$1" "${@:2}" >/dev/null; }
locked=(--read-only --cap-drop all --security-opt no-new-privileges --pids-limit 100)

start db --network "$name-data" --memory 512m -e POSTGRES_PASSWORD=e2e "$POSTGRES" -c fsync=off
start dex --network "$name-data" --memory 256m -p 127.0.0.1::5556 -v "$dir/dex.yaml:/etc/dex/config.yaml:ro,z" "$DEX" dex serve /etc/dex/config.yaml
start s3 --network "$name-data" --memory 512m --tmpfs /data:size=300m -e ROOT_ACCESS_KEY=e2e -e ROOT_SECRET_KEY=e2e-secret \
  --entrypoint sh "$S3" -c 'mkdir -p /data/quarantine /data/release && exec versitygw --port :7070 posix /data'
# ClamAV unpacks up to 2 GB. In a read-only container, Podman keeps /tmp in memory, so it uses another directory, which
# belongs to this user in the image.
podman run --rm --network none "${locked[@]}" --memory 64m -v "$name-scanner:/scanner" "$SCANNER"
start clamav --network "$name-scan" "${locked[@]}" --user clamav --memory 3g -v /var/log/clamav -v /var/lib/clamav -e TMPDIR=/var/log/clamav \
  -v "$name-scanner:/scanner:ro" --entrypoint sh "$CLAMAV" -c 'cp /scanner/current/packstation.* /var/lib/clamav/
    date "+ClamAV-VDB:%d %b %Y" >/var/lib/clamav/daily.ctd # clamav.sh waits for signatures of today
    exec sh /scanner/current/clamav.sh'

# Over TCP: while the image sets itself up, the server listens on its socket only.
wait_for db podman exec "$name-db" pg_isready -q -h 127.0.0.1 -U postgres
sql() { podman exec -i "$name-db" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres "$@"; }
sql <<'SQL'
CREATE ROLE packstation_owner LOGIN PASSWORD 'e2e';
CREATE ROLE packstation LOGIN PASSWORD 'e2e';
CREATE DATABASE packstation OWNER packstation_owner;
SQL
dex=http://$(podman port "$name-dex" 5556/tcp)/dex
wait_for dex curl -fs "$dex/.well-known/openid-configuration"

cat >"$dir/central" <<TEXT
PACKSTATION_LISTEN=:8080
PACKSTATION_INTERNAL_LISTEN=:9443
PACKSTATION_KEYS_DIR=/var/lib/packstation/keys
PACKSTATION_DATABASE_URL=postgres://packstation:e2e@db/packstation?sslmode=disable
PACKSTATION_OIDC_ISSUER=$issuer
PACKSTATION_OIDC_ALLOW_HTTP=true
PACKSTATION_OIDC_API_AUDIENCES=packstation
PACKSTATION_UPLOADS_MAX_TOTAL_BYTES=10000000000
TEXT
for s in QUARANTINE RELEASE; do
  cat >>"$dir/central" <<TEXT
PACKSTATION_${s}_S3_ENDPOINT=http://s3:7070
PACKSTATION_${s}_S3_REGION=us-east-1
PACKSTATION_${s}_S3_BUCKET=$(tr '[:upper:]' '[:lower:]' <<<"$s")
PACKSTATION_${s}_S3_ACCESS_KEY=e2e
PACKSTATION_${s}_S3_SECRET_KEY=e2e-secret
PACKSTATION_${s}_S3_ALLOW_HTTP=true
TEXT
done
central=("${locked[@]}" --memory 512m --env-file "$dir/central" -v "$name-keys:/var/lib/packstation")
once() { podman run --rm --network "$name-data" "${central[@]}" "$@"; }
once -e PACKSTATION_DATABASE_MIGRATION_URL='postgres://packstation_owner:e2e@db/packstation?sslmode=disable' "$IMAGE" migrate
once "$IMAGE" init --admin-group research/admins
once "$IMAGE" grant --role submitter --group research
# The signatures in the image are as old as the image. A real installation updates them.
sql packstation -c "INSERT INTO policy_versions (version, document) SELECT version + 1, regexp_replace(document, 'maxSignatureAge: [0-9]+d', 'maxSignatureAge: any') FROM policy_versions"

start central --network "$name-data" --network "$name-scan" -p 127.0.0.1::8080 "${central[@]}" "$IMAGE" serve
url=http://$(podman port "$name-central" 8080/tcp)
wait_for central curl -fs "$url/readyz"

token() { # person
  curl -fsS -u cli:cli-secret "$dex/token" -d grant_type=password -d "username=$1@example.org" -d password=password \
    --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
}
join=$(curl -fsS -H "Authorization: Bearer $(token ada)" -H 'Content-Type: application/json' "$url/api/v1/components" \
  -d '{"kind": "worker", "name": "scanner-1", "scanners": ["clamav"]}' | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_token"]["value"])')
cat >"$dir/worker" <<TEXT
PACKSTATION_WORKER_URL=https://central:9443
PACKSTATION_WORKER_DIR=/var/lib/packstation
PACKSTATION_WORKER_JOIN_TOKEN=$join
PACKSTATION_WORKER_SCANNERS=clamav=http://clamav:8000
TEXT
start worker --network "$name-scan" "${locked[@]}" --memory 256m --env-file "$dir/worker" -v "$name-worker:/var/lib/packstation" "$IMAGE" worker

# ClamAV reads files from attackers. It is in the same network as the worker, and has tools to try this with.
reach() { podman exec "$name-clamav" nc -z -w 2 "$1" "$2" >/dev/null 2>&1; }
db=$(podman inspect "$name-db" --format "{{(index .NetworkSettings.Networks \"$name-data\").IPAddress}}")
reach central 9443 || { echo "ClamAV cannot reach Central Packstation, so the next checks say nothing" >&2; exit 1; }
for target in "db 5432" "$db 5432" "1.1.1.1 443"; do
  # shellcheck disable=SC2086 # host and port
  ! reach $target || { echo "ClamAV can reach $target" >&2; exit 1; }
done

wait "$compiling" || { echo "the test does not compile" >&2; exit 1; }
cd test/e2e
PACKSTATION_E2E_URL=$url PACKSTATION_E2E_TOKEN=$(token uma) "$dir/e2e.test" -test.count=1 -test.v -test.timeout=10m
