#!/usr/bin/env bash
# Restores a backup of the database with the container image, in the order of docs/backup.md. The pods are
# started with podman kube play, and have names and ports of their own.
# After a failure, the logs are in dist/restore.log.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=${IMAGE:?set it to the image to test}
command -v jq >/dev/null || { echo "jq is missing: the guide needs it to compare the audit events" >&2; exit 1; }
POSTGRES=$(scripts/image.sh postgres)
DEX=ghcr.io/dexidp/dex:v2.46.1

name=packstation-restore-$$
dir=$(mktemp -d)
mkdir -p dist

cleanup() {
  status=$?
  trap '' TERM INT
  if [ "$status" != 0 ]; then
    for c in db dex central; do echo "--- $c"; podman logs "$name-$c-$c" 2>&1 || true; done >dist/restore.log
    echo "the logs of the containers are in dist/restore.log" >&2
  fi
  podman pod rm -f -t 1 --ignore "$name-central" "$name-dex" "$name-db" >/dev/null
  podman volume rm -f "$name-database" "$name-data" >/dev/null
  podman network rm -f "$name" >/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
fail() { echo "FAIL  $*" >&2; exit 1; }
wait_for() { # pod, command
  local c=$1 tries=0
  shift
  until "$@" >/dev/null 2>&1; do
    [ $((tries += 1)) -le 120 ] || fail "$c does not start"
    sleep 0.5
  done
}

podman network create "$name" >/dev/null
issuer=http://$name-dex:5556/dex
sed "s#^issuer: .*#issuer: $issuer#" scripts/dex.yaml >"$dir/dex.yaml"
chmod 755 "$dir" && chmod 644 "$dir/dex.yaml" # Dex runs as another user

cat >"$dir/db.yaml" <<TEXT
apiVersion: v1
kind: Pod
metadata: {name: $name-db}
spec:
  containers:
    - name: db
      image: $POSTGRES
      args: [postgres, -c, fsync=off]
      env: [{name: POSTGRES_PASSWORD, value: test}]
      resources: {limits: {memory: 512Mi}}
      volumeMounts: [{name: database, mountPath: /var/lib/postgresql/data}]
  volumes: [{name: database, persistentVolumeClaim: {claimName: $name-database}}]
TEXT
cat >"$dir/dex-pod.yaml" <<TEXT
apiVersion: v1
kind: Pod
metadata: {name: $name-dex}
spec:
  containers:
    - name: dex
      image: $DEX
      args: [dex, serve, /etc/dex/config.yaml]
      resources: {limits: {memory: 256Mi}}
      volumeMounts: [{name: config, mountPath: /etc/dex/config.yaml, readOnly: true}]
  volumes: [{name: config, hostPath: {path: $dir/dex.yaml, type: File}}]
TEXT
database="@$name-db/packstation?sslmode=disable"
cat >"$dir/env" <<TEXT
PACKSTATION_LISTEN=:8080
PACKSTATION_QUARANTINE_PATH=/var/lib/packstation/quarantine
PACKSTATION_RELEASE_PATH=/var/lib/packstation/release
PACKSTATION_UPLOADS_MIN_FREE_BYTES=0
PACKSTATION_DATABASE_URL=postgres://packstation:test$database
PACKSTATION_OIDC_ISSUER=$issuer
PACKSTATION_OIDC_ALLOW_HTTP=true
PACKSTATION_OIDC_API_AUDIENCES=packstation
TEXT
cat >"$dir/central.yaml" <<TEXT
apiVersion: v1
kind: Pod
metadata: {name: $name-central}
spec:
  restartPolicy: Never
  containers:
    - name: central
      image: $IMAGE
      imagePullPolicy: Never
      args: [serve]
      env:
$(sed -E 's/^([^=]+)=(.*)$/        - {name: \1, value: "\2"}/' "$dir/env")
      securityContext: {readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      resources: {limits: {memory: 512Mi}}
      volumeMounts: [{name: data, mountPath: /var/lib/packstation}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: $name-data}}]
TEXT

play() { podman kube play --quiet --network "$name" "$@" >/dev/null; }
once() { podman run --rm --network "$name" --env-file "$dir/env" "$@"; }
sql() { podman exec -i "$name-db-db" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres "$@"; }
start_db() {
  play "$dir/db.yaml"
  # Over TCP: while the image sets itself up, the server listens on its socket only.
  wait_for db podman exec "$name-db-db" pg_isready -q -h 127.0.0.1 -U postgres
  sql <<'SQL'
CREATE ROLE packstation_owner LOGIN PASSWORD 'test';
CREATE ROLE packstation LOGIN PASSWORD 'test';
CREATE DATABASE packstation OWNER packstation_owner;
SQL
}
start_central() {
  play --publish 127.0.0.1::8080 "$dir/central.yaml"
  url=http://$(podman port "$name-central-central" 8080/tcp)
  wait_for central curl -fs "$url/readyz"
}
# Podman ends all containers of a pod at once, also the one with the network. If that one is first, central cannot tell the
# database that it leaves, and its connections stay open for hours.
stop_central() {
  podman stop "$name-central-central" >/dev/null
  podman kube down "$dir/central.yaml" >/dev/null
}
token() { # person
  curl -fsS -u cli:cli-secret "$dex/token" -d grant_type=password -d "username=$1@example.org" -d password=password \
    --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
}
api() { # person, path, more arguments for curl
  curl -sS -H "Authorization: Bearer $(token "$1")" -H 'Content-Type: application/json' "$url/api/v1/$2" "${@:3}"
}
field() { python3 -c 'import json, sys; print(json.load(sys.stdin).get(sys.argv[1]))' "$1"; }
answers() { # what, person, code
  local got
  got=$(api "$2" me | field code)
  [ "$got" = "$3" ] || fail "$1: $2 gets $got, not $3"
}

play --publish 127.0.0.1::5556 "$dir/dex-pod.yaml"
start_db
dex=http://$(podman port "$name-dex-dex" 5556/tcp)/dex
wait_for dex curl -fs "$dex/.well-known/openid-configuration"
once -e PACKSTATION_DATABASE_MIGRATION_URL="postgres://packstation_owner:test$database" "$IMAGE" migrate
once "$IMAGE" init --admin-group research/admins
once "$IMAGE" grant --role submitter --group research
start_central
answers "before the backup" uma None

# A role that an admin made, and that rob has next to the one of uma
submitter=$(api uma me | jq -c .permissions)
may() { # what, the permissions that only this role gives rob
  local got
  got=$(api rob me | jq -r '.permissions - $submitter | sort | join(" ")' --argjson submitter "$submitter")
  [ "$got" = "$2" ] || fail "$1: rob may $got, not $2"
}
role=$(api ada roles -d '{"name": "Second look", "permissions": ["submissions:read", "submissions:release", "releases:read"]}' | field id)
api ada grants -d "{\"role\": \"$role\", \"group\": \"research/releasers\"}" >/dev/null
may "before the backup" "releases:read submissions:read submissions:release"

# A released file. The scan is only written into the database, because ClamAV needs 3 GB of memory. The copy is real.
echo "The released file" >"$dir/file"
upload=$(api uma submissions -d '{"filename": "file"}' | field id)
curl -fsS -X PUT -H "Authorization: Bearer $(token uma)" -H 'Content-Type: application/octet-stream' --data-binary "@$dir/file" "$url/api/v1/submissions/$upload/content" >/dev/null
sql packstation <<SQL
BEGIN;
DELETE FROM jobs WHERE submission_id = '$upload';
INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, expire_after, evaluated_at)
  SELECT 'evl_1', submission_id, false, (SELECT max(version) FROM policy_versions), digest, '{}', '{}', '{"uploader": true, "users": [], "groups": []}', '{central}', 'ALLOW_AUTOMATIC', 'rule', 86400, now() FROM objects WHERE submission_id = '$upload';
INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_1', 'evl_1', 'test', now() + interval '1 day');
INSERT INTO jobs (id, submission_id, uploader, kind, authorization_id) SELECT 'job_1', id, uploader, 'release', 'aut_1' FROM submissions WHERE id = '$upload';
UPDATE submissions SET state = 'RELEASING', state_changed_at = now() WHERE id = '$upload';
COMMIT;
SQL
released() { release=$(api uma "submissions/$upload" | field release_id) && [ "$release" != None ]; }
wait_for "the release" released
download() { # what, code
  local got
  got=$(api uma "releases/$release/content" -o "$dir/got" -w '%{http_code}')
  [ "$got" = "$2" ] || fail "$1: the download gets $got, not $2: $(cat "$dir/got")"
  [ "$2" != 200 ] || cmp "$dir/file" "$dir/got" || fail "$1: the download is another file"
}
download "before the backup" 200

# The backup, and what happens after it
events() { sleep 1.5; podman logs "$name-central-central" 2>/dev/null; } # the export looks for new events once a second
events >"$dir/before.jsonl"
podman exec "$name-db-db" pg_dump -Fc -h 127.0.0.1 -U postgres packstation >"$dir/packstation.dump"
[ "$(api ada "releases/$release/revoke" -d '{"reason": "wrong file"}' | field status)" = revoked ] || fail "the release cannot be revoked"
once "$IMAGE" block-user uma@example.org
answers "after the backup" uma unauthenticated
api ada "roles/$role?replaces=1" -X PUT -d '{"name": "Second look", "permissions": ["submissions:read"]}' >/dev/null
may "after the backup" "submissions:read"
# "restored" names a time one minute too early, to be safe. Without the events from before the backup, the guide must find
# exactly what was lost.
events | tail -n +"$(($(wc -l <"$dir/before.jsonl") + 1))" >"$dir/events.jsonl"

# The database is lost
stop_central
podman kube down --force "$dir/db.yaml" >/dev/null
! podman volume exists "$name-database" || fail "the volume of the database is still there"
start_db
podman exec -i "$name-db-db" pg_restore --exit-on-error -h 127.0.0.1 -U postgres -d packstation <"$dir/packstation.dump"
sql packstation -c 'VACUUM ANALYZE'
# For a table that the user must not touch, it only prints a warning.
found=$(sql packstation -At -c 'SELECT relname FROM pg_stat_user_tables WHERE last_vacuum IS NULL OR last_analyze IS NULL')
[ -z "$found" ] || fail "no statistics after the restore: $found"
echo "ok    all tables have statistics after the restore"
once -e PACKSTATION_DATABASE_MIGRATION_URL="postgres://packstation_owner:test$database" "$IMAGE" migrate
! once -v "$name-data:/var/lib/packstation" "$IMAGE" serve >"$dir/out" 2>&1 || fail "central starts with a restored database"
grep -q 'run packstation restored first' "$dir/out" || fail "central with a restored database: $(cat "$dir/out")"
echo "ok    central does not start with a restored database"

once "$IMAGE" restored --yes >"$dir/out"
grep -q '"group research/admins"' "$dir/out" || fail "the admins are not listed: $(cat "$dir/out")"
start_central
answers "in restore mode" uma restore_mode
answers "in restore mode" rob restore_mode
answers "in restore mode" ada None

# The command from the guide finds what was lost.
since=$(sed -n 's/^look at exported audit events since: //p' "$dir/out")
sed -n '/^ *jq -c --arg since/,/events.jsonl/p' docs/backup.md | sed "s/--arg since [^ ]*/--arg since $since/" >"$dir/compare.sh"
found=$(cd "$dir" && bash compare.sh | python3 -c 'import json, sys; print(*(json.loads(line)["action"] for line in sys.stdin))')
[ "$found" = "release.revoke user.block role.update" ] || fail "the guide finds these lost changes: $found"
echo "ok    the audit events show what was lost"

# The other one adds the content that was refused.
docker() { sql "${@:6}"; } # without "compose exec -T database psql"
export -f docker sql
export name
sed -n '/^ *jq -r --arg since/,/```/{/```/!p}' docs/backup.md | sed "s/--arg since [^ ]*/--arg since $since/" >"$dir/refuse.sh"
(cd "$dir" && bash -e -o pipefail refuse.sh)
[ "$(sql packstation -At -c 'SELECT digest FROM refused_contents')" = "$(sha256sum <"$dir/file" | cut -d' ' -f1)" ] || fail "the content of the revoked release is not refused"
echo "ok    content that was refused after the backup is refused again"

at=$(api ada restore | field restored_at)
[ "$(api ada restore/finish -d "{\"restored_at\": \"$at\"}" | field restoring)" = False ] || fail "restore mode does not end"
answers "after restore mode" uma None
may "after the restore" "releases:read submissions:read submissions:release"
echo "ok    everybody can work after restore mode, also with a custom role"

download "after the restore" 409
[ "$(field code <"$dir/got")" = release_paused ] || fail "after the restore: $(cat "$dir/got")"
api ada 'releases?status=paused' >"$dir/got"
[ "$(jq -r '.items[]?.id' "$dir/got")" = "$release" ] || fail "the paused release is not in the list: $(cat "$dir/got")"
api rob "releases/$release/confirm" -d '{}' >"$dir/got"
[ "$(field status <"$dir/got")" = active ] || fail "the release cannot be confirmed: $(cat "$dir/got")"
download "after the confirmation" 200
echo "ok    a released file waits for a confirmation"

# Moved without a loss
stop_central
sql -c 'ALTER DATABASE packstation RENAME TO before' -c 'CREATE DATABASE packstation OWNER packstation_owner TEMPLATE before'
once "$IMAGE" restored --moved
start_central
answers "after the move" uma None
echo "ok    a moved database works"
