#!/usr/bin/env bash
# Starts the files in deploy/kube with podman kube play and the container image, scans files, and checks what the containers
# can reach. After a failure, the log is in dist/kube.log.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
# shellcheck source=scripts/deployment-checks.sh
. scripts/deployment-checks.sh

export PACKSTATION_IMAGE=${IMAGE:?set it to the image to test}
export PACKSTATION_NAME=packstation-kube-$$ # not the names of a real one
ENGINE=podman
DEX=ghcr.io/dexidp/dex:v2.46.1

name=$PACKSTATION_NAME
dir=$(mktemp -d)
mkdir -p dist
kube() { "$dir/deploy/kube/play.sh" "$@"; }
container() { # service
  case $1 in
    central | migrate | worker | gate) echo "$name-$1-packstation" ;;
    nginx) echo "$name-nginx-nginx" ;;
    database) echo "$name-database-postgres" ;;
    clamav) echo "$name-clamav-clamd" ;;
    signatures) echo "$name-signatures-freshclam" ;;
  esac
}
sql() { podman exec "$(container database)" psql -At packstation -c "$1"; }

services=(nginx central database worker gate clamav signatures)
cleanup() {
  status=$?
  trap '' TERM INT
  if [ "$status" != 0 ]; then
    for c in $(podman ps -a --filter "name=^$name-" --format '{{.Names}}'); do echo "--- $c"; podman logs "$c" 2>&1 || true; done >"$root/dist/kube.log"
    podman ps -a --filter "name=^$name-" >&2 || true
    echo "the logs of the containers are in dist/kube.log" >&2
    [ -z "${CI:-}" ] || cat "$root/dist/kube.log" >&2 # the file is gone with the runner
  fi
  podman pod ls -q --filter "name=^$name-" | xargs -r podman pod rm -f -t 1 >/dev/null || true
  podman rm -f -t 1 --ignore "$name-dex" >/dev/null || true
  podman volume ls -q --filter "name=^$name-" | xargs -r podman volume rm -f >/dev/null || true
  podman network ls -q --filter "name=^$name-" | xargs -r podman network rm -f >/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
wait_for() { # seconds, what, a command that succeeds then
  local end=$((SECONDS + $1))
  until "${@:3}"; do
    [ $SECONDS -lt $end ] || fail "waited too long: $2"
    sleep 0.5
  done
}
works() { podman logs "$1" 2>&1 | grep 'the scanner works' >/dev/null; }

compile_scan
other=$(open_on 9443) # another program can use it here

cp -r deploy "$dir/deploy"
cd "$dir"
prepare http://dex:5556/dex
# For the test: only the new signatures, which take a third of the memory, and no downloads
no_downloads "$only_new" >/dev/null

# What must stop play.sh before it starts anything
export args='"version"' # it has a variable with this name
refuses() { # what, the message, command
  ! "${@:3}" >"$dir/out" 2>&1 || fail "play.sh accepts $1"
  grep -q "$2" "$dir/out" || fail "play.sh says about $1: $(cat "$dir/out")"
  [ -z "$(podman pod ls -q --filter "name=^$name-")" ] || fail "play.sh starts pods with $1"
}
sed -i '/^PACKSTATION_CENTRAL_URL=/d' .env
refuses "a worker without the address of central" "set PACKSTATION_CENTRAL_URL" kube worker
setting PACKSTATION_CENTRAL_URL https://central:9443
for missing in NAME IMAGE; do
  setting PACKSTATION_SCANNER_NAME acme
  setting PACKSTATION_SCANNER_IMAGE localhost/scanner:none
  sed -i "/^PACKSTATION_SCANNER_$missing=/d" .env
  refuses "a scanner without PACKSTATION_SCANNER_$missing" "set PACKSTATION_SCANNER_$missing" kube scanner
done
setting PACKSTATION_SCANNER_IMAGE localhost/scanner:none
for command in "worker central" "worker gate" "worker scan" "scanner central" "scanner gate" "scanner scanner"; do
  read -r command part <<<"$command"
  podman network create "$name-$part" >/dev/null
  refuses "a network that is not internal" "$name-$part is not internal" kube "$command"
  podman network ls -q --filter "name=^$name-" | xargs podman network rm >/dev/null # play.sh has created the others
done
refuses "a line break" "line break" kube run version $'a\nb'
# Files that the site has changed
for args_line in '# args: [serve]\n\1args:\n\1  - serve' 'args: ["serve"] # was args: [serve]'; do
  sed "s/^\( *\)args: \[serve\]/\1$args_line/" ../deploy/kube/central.yaml >kube/central.yaml
  refuses "a changed file that would start the server" 'site/kube/central.yaml needs the line "args: \[serve\]"' kube run restored --yes
done
rm kube/central.yaml
echo "ok    play.sh refuses a network that is not internal, a worker without an address, a scanner without a name or an image, a line break, and a file that would start the server"

python3 -c 'import socket, sys, time
s = socket.create_server(("", int(sys.argv[1]))); time.sleep(300)' "$port" & holder=$!
! kube central 2>"$dir/out" || fail "play.sh central has the exit code 0, but nginx does not run"
kill "$holder"
grep -q "nginx does not start.*bind() to .*:$port failed" "$dir/out" || fail "play.sh central with a port in use says: $(cat "$dir/out")"
echo "ok    play.sh central says why nginx does not start"
podman pod stop -t 1 "$name-nginx" >/dev/null # it does not stop by itself while it waits for the port
kube down # the networks stay, as play.sh created them

podman run -d --name "$name-dex" --memory 256m --network "$name-public:alias=dex" -p 127.0.0.1::5556 -v "$PWD/dex.yaml:/etc/dex/config.yaml:ro,z" "$DEX" dex serve /etc/dex/config.yaml >/dev/null
dex=http://$(podman port "$name-dex" 5556)/dex
! kube run no-such-command 2>"$dir/out" || fail "a command that fails has the exit code 0"
grep -q 'no-such-command' "$dir/out" || fail "the message of a command is lost: $(cat "$dir/out")"
kube run init --admin-group research/admins
kube run grant --role submitter --group research
allow_old_signatures >/dev/null

kube run version >"$dir/first" 2>&1 & first=$!
kube run version >"$dir/second" 2>&1 & second=$!
wait "$first" || fail "one of two commands at the same time: $(cat "$dir/first")"
wait "$second" || fail "one of two commands at the same time: $(cat "$dir/second")"
grep -q 'waiting for another play.sh' "$dir/first" "$dir/second" || fail "no command says that it waits"
echo "ok    a second command waits for the first"

kube central
ready
kube central
ready
echo "ok    central starts at the first try, also after a change"

# An upload that needs longer than the 10 seconds that Podman gives a container
head -c 32000000 /dev/zero >"$dir/slow"
upload=$(curl -fsS -H "Authorization: Bearer $(token uma)" -H 'Content-Type: application/json' "$url/api/v1/submissions" -d '{"filename": "slow"}' |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
curl -sS --limit-rate 1600k -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $(token uma)" -H 'Content-Type: application/octet-stream' \
  -T "$dir/slow" "$url/api/v1/submissions/$upload/content" >"$dir/code" 2>"$dir/out" & slow=$!
sleep 2
kube central
wait "$slow" || true
[ "$(cat "$dir/code")" = 200 ] || fail "an upload during play.sh central ends with $(cat "$dir/code" "$dir/out")"
ready
echo "ok    play.sh central waits for a running upload"

sed 's/args: \[migrate\]/args: [no-such-command]/' ../deploy/kube/migrate.yaml >kube/migrate.yaml
! kube central 2>"$dir/out" || fail "play.sh central has the exit code 0, but migrate fails"
grep -q 'no-such-command' "$dir/out" || fail "play.sh central with a migrate that fails says: $(cat "$dir/out")"
rm kube/migrate.yaml
answers
echo "ok    central goes on if the new version cannot prepare the database"

started() { podman inspect -f '{{.State.StartedAt}}' "$(container central)"; }
before=$(started)
! PACKSTATION_IMAGE=localhost/no-such-image:1 kube central 2>"$dir/out" || fail "play.sh central has the exit code 0, but the image is missing"
[ "$(started)" = "$before" ] || fail "play.sh central stops the server before it has the new image"
echo "ok    central is not stopped if the new image is missing"
[ "$(open_on 9443)" = "$other" ] || fail "without PLAY_CENTRAL_OPTIONS, port 9443 is open on $(open_on 9443), and before the test on ${other:-none}"

# After a restart of the host, podman-restart.service starts everything at once. The order can be the wrong one.
always() { podman ps -a -q --filter "name=^$name-$1-" --filter restart-policy=always; }
for s in nginx central database; do podman pod stop -t 10 "$name-$s" >/dev/null; done
for s in nginx central database; do
  [ -n "$(always "$s")" ] || fail "podman-restart.service would not start $s"
  podman start "$(always "$s")" >/dev/null
  sleep 1
done
answers
echo "ok    the containers find each other when they start in the wrong order"

read -r _ join <<<"$(register scanner-1)"
echo "$join" >secrets/worker/join-token
sed 's/memory: 256Mi/memory: 300Mi/' ../deploy/kube/worker.yaml >kube/worker.yaml
kube worker 2>"$dir/out"
grep -q 'site/kube/worker.yaml' "$dir/out" || fail "play.sh does not say that it uses site/kube/worker.yaml: $(cat "$dir/out")"
[ "$(podman inspect "$(container worker)" --format '{{.HostConfig.Memory}}')" = $((300 << 20)) ] || fail "play.sh does not use the file in site/kube"
podman pod stop -t 1 "$name-central" >/dev/null # and the worker starts without it
podman restart -t 1 "$(container worker)" >/dev/null
sleep 2
podman pod start "$name-central" >/dev/null
answers
wait_for 120 "the scanner works" works "$(container worker)"
check_addresses

for s in "${services[@]}"; do check_locked "$s"; done
grep -vE 'readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: \{drop: \[ALL\]\}' ../deploy/kube/migrate.yaml | grep securityContext && fail "migrate is not locked"

# Only migrate can log in as the owner.
! podman run --rm --network none --user 65532:65532 -v "$name-database-socket:/run/postgresql" -e PACKSTATION_DATABASE_URL='postgres://packstation@/packstation?host=/run/postgresql' \
  -e PACKSTATION_DATABASE_MIGRATION_URL='postgres://packstation_owner@/packstation?host=/run/postgresql' "$IMAGE" migrate 2>"$dir/out" || fail "central can log in as the owner of the database"
grep -q 'Peer authentication failed for user "packstation_owner"' "$dir/out" || fail "central as the owner: $(cat "$dir/out")"
echo "ok    central cannot log in as the owner of the database"

# What can be reached. Each part also has targets that it must reach, or the others say nothing.
clamav_image=$(podman inspect "$(container clamav)" --format '{{.Image}}')
inside() { podman run --rm --pod "$name-$1" --entrypoint "$2" "$clamav_image" "${@:3}"; }
address() { # service, network
  podman inspect "$(podman pod inspect "$name-$1" --format '{{.InfraContainerID}}')" --format "{{(index .NetworkSettings.Networks \"$name-$2\").IPAddress}}"
}
central=$(address central central) central_public=$(address central public)
[ -n "$central" ] && [ -n "$central_public" ] || fail "central has no address"
targets=(127.0.0.1:3310 "$central:9443" "$central_public:9443" "host.containers.internal:$port" 1.1.1.1:443 clamav:3310 database.clamav.net:443 dex:5556 central:9443 gate:9443 "$central:8080" database:5432)
found=$(reached clamav "${targets[@]}")
[ "$found" = "127.0.0.1:3310 clamav:3310" ] || fail "ClamAV reaches $found"
found=$(reached worker "${targets[@]}")
[ "$found" = "clamav:3310 gate:9443" ] || fail "the worker reaches $found"
found=$(reached gate central:9443)
[ "$found" = central:9443 ] || fail "the gate does not reach central"
found=$(reached signatures "${targets[@]}")
[[ $found = *database.clamav.net:443* && $found != *:9443* && $found != *clamav:3310* && $found != *dex* ]] || fail "the updates reach $found"
outside_names "$name-scan" "$name-gate"
gate_buffers
slow_clients
networks() { podman inspect "$(podman pod inspect "$name-$1" --format '{{.InfraContainerID}}')" --format '{{.HostConfig.NetworkMode}} {{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}'; }
[ "$(networks clamav)" = "bridge $name-scan " ] || fail "ClamAV has the networks $(networks clamav)"
[[ $(networks database) = none* ]] || fail "the database has the networks $(networks database)"
[ "$(podman exec "$(container database)" sh -c 'ls /sys/class/net')" = lo ] || fail "the database has a network"
echo "ok    ClamAV reaches nothing, the worker only the gate and ClamAV, and the database has no network"
scan

# The other commands of the guide: a new certificate, a backup, and its restore into an empty volume
podman exec "$(container nginx)" nginx -s reload 2>/dev/null || fail "nginx cannot read its files again"
podman exec -i "$(container database)" pg_dump -Fc packstation >"$dir/packstation.dump"
podman cp "$(container central):/var/lib/packstation/keys" "$dir/keys"
! PACKSTATION_IMAGE=localhost/packstation:none kube run version 2>/dev/null || fail "play.sh runs an image that does not exist"
kube down
[ -z "$(podman pod ls -q --filter "name=^$name-")" ] || fail "play.sh down leaves pods"
podman volume rm "$name-database" "$name-keys" >/dev/null
podman run --rm --memory 64m -v "$name-keys:/new" -v "$dir/keys:/old:ro,z" --user root --entrypoint sh "$clamav_image" -c 'cp /old/* /new/ && chown -R 65532:65532 /new && chmod 600 /new/*'
kube database
podman exec -i "$(container database)" pg_restore --exit-on-error -d packstation <"$dir/packstation.dump"
podman exec -i "$(container database)" psql -q -d packstation -c 'VACUUM ANALYZE'
kube run restored --moved >/dev/null
kube run ca create >"$dir/out"
[ "$(grep -c '^kept the' "$dir/out")" = 2 ] || fail "the restored keys are not used: $(cat "$dir/out")"

# A worker on another host, here with another copy of the files and another name
host=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
worker_port=$((port - 10000))
setting PLAY_CENTRAL_OPTIONS "--publish $host:$worker_port:9443"
kube run version >/dev/null
kube central
ready
[ "$(open_on "$worker_port")" = "$host" ] || fail "the port for workers is open on $(open_on "$worker_port"), not only on $host"
echo "ok    the port for workers is closed, and with PLAY_CENTRAL_OPTIONS open only on one address"
found=$(sql "SELECT count(*) FROM components")
[ "$found" = 1 ] || fail "after the restore, the database has $found workers"
podman run --rm --entrypoint nc "$clamav_image" -z -w 3 "$host" "$worker_port" || host=host.containers.internal # Podman 5
mkdir "$dir/other"
cp -r "$dir/deploy" "$dir/other/deploy"
cd "$dir/other"
cp -r deploy/example site
cd site
chmod 700 secrets
no_downloads "$only_new" >/dev/null
read -r _ join <<<"$(register scanner-2)"
echo "$join" >secrets/worker/join-token
printf '%s\n' "PACKSTATION_IMAGE=\"$IMAGE\"" "PACKSTATION_CENTRAL_URL='https://$host:$worker_port'" "PACKSTATION_NAME=$name-2" >.env
env -u PACKSTATION_IMAGE -u PACKSTATION_NAME ../deploy/kube/play.sh worker
wait_for 120 "the scanner of the second worker works" works "$name-2-worker-packstation"
scan clean
echo "ok    a worker of its own scans files"
diff -r "$root/deploy" "$dir/deploy" || fail "the test has changed a file that an update replaces"
