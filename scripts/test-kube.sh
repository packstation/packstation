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
export PACKSTATION_WORKER_URL=https://central:9443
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

cp -r deploy "$dir/deploy"
cd "$dir/deploy/compose"
prepare http://dex:5556/dex
# For the test: only the new signatures, which take a third of the memory, and no downloads
sed -i 's#- cp /etc/clamav/packstation\.\* .*#- "rm -f /var/lib/clamav/main* \&\& cp /etc/clamav/packstation.* /var/lib/clamav/ \&\& exec sleep infinity"#; s/^  restartPolicy: Always/&\n  terminationGracePeriodSeconds: 0/' ../kube/signatures.yaml
grep -q 'sleep infinity' ../kube/signatures.yaml || fail "signatures.yaml still downloads"

# What must stop play.sh before it starts anything
export args='"version"' # it has a variable with this name
refuses() { # what, the message, command
  ! "${@:3}" >"$dir/out" 2>&1 || fail "play.sh accepts $1"
  grep -q "$2" "$dir/out" || fail "play.sh says about $1: $(cat "$dir/out")"
  [ -z "$(podman pod ls -q --filter "name=^$name-")" ] || fail "play.sh starts pods with $1"
}
refuses "a worker without the address of central" "set PACKSTATION_WORKER_URL" env -u PACKSTATION_WORKER_URL "$dir/deploy/kube/play.sh" worker
for part in central gate scan; do
  podman network create "$name-$part" >/dev/null
  refuses "a network that is not internal" "$name-$part is not internal" kube worker
  podman network rm "$name-$part" >/dev/null
done
refuses "a line break" "line break" kube run version $'a\nb'
echo "ok    play.sh refuses a network that is not internal, a worker without an address, and a line break"

python3 -c 'import socket, sys, time
s = socket.create_server(("", int(sys.argv[1]))); time.sleep(300)' "$port" & holder=$!
! kube central 2>"$dir/out" || fail "play.sh central has the exit code 0, but nginx does not run"
kill "$holder"
grep -q "nginx does not start.*bind() to .*:$port failed" "$dir/out" || fail "play.sh central with a port in use says: $(cat "$dir/out")"
echo "ok    play.sh central says why nginx does not start"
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
echo "$join" >secrets/join-token
kube worker
podman pod stop -t 1 "$name-central" >/dev/null # and the worker starts without it
podman restart -t 1 "$(container worker)" >/dev/null
sleep 2
podman pod start "$name-central" >/dev/null
answers
wait_for 120 "the scanner works" works "$(container worker)"
check_addresses

for s in "${services[@]}"; do check_locked "$s"; done
grep -vE 'readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: \{drop: \[ALL\]\}' ../kube/migrate.yaml | grep securityContext && fail "migrate is not locked"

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
! PACKSTATION_IMAGE=localhost/packstation:none kube run version 2>/dev/null || fail "play.sh runs an image that does not exist"
kube down
[ -z "$(podman pod ls -q --filter "name=^$name-")" ] || fail "play.sh down leaves pods"
podman volume rm "$name-database" >/dev/null
kube database
podman exec -i "$(container database)" pg_restore --exit-on-error -d packstation <"$dir/packstation.dump"
kube run restored --moved >/dev/null

# A worker on another host, here with another copy of the files and another name
host=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
worker_port=$((port - 10000))
sed -i "s/# ports: \\(.*\\)hostPort: 9443, hostIP: 10.0.0.5/ports: \\1hostPort: $worker_port, hostIP: $host/" ../kube/central.yaml
grep -q "^      ports: .*hostPort: $worker_port, hostIP: $host" ../kube/central.yaml || fail "central.yaml has no port to turn on"
kube run version >/dev/null
kube central
ready
found=$(sql "SELECT count(*) FROM components")
[ "$found" = 1 ] || fail "after the restore, the database has $found workers"
podman run --rm --entrypoint nc "$clamav_image" -z -w 3 "$host" "$worker_port" || host=host.containers.internal # Podman 5
cp -r "$root/deploy" "$dir/other"
cp ../kube/signatures.yaml "$dir/other/kube/"
cd "$dir/other/compose"
mkdir -m 700 secrets
read -r _ join <<<"$(register scanner-2)"
echo "$join" >secrets/join-token
printf '%s\n' "PACKSTATION_IMAGE=\"$IMAGE\"" "PACKSTATION_WORKER_URL='https://$host:$worker_port'" "PACKSTATION_NAME=$name-2" >.env
env -u PACKSTATION_IMAGE -u PACKSTATION_NAME -u PACKSTATION_WORKER_URL ../kube/play.sh worker
wait_for 120 "the scanner of the second worker works" works "$name-2-worker-packstation"
scan clean
echo "ok    a worker of its own scans files"
