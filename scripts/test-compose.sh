#!/usr/bin/env bash
# Starts the files in deploy/compose with the container image, scans files, and checks what the containers can reach.
# Compose comes from an image, unless COMPOSE is another command, for example "docker compose". ENGINE is podman or docker.
# With the argument "alone", there are two workers, each a project of its own, as on other hosts. They have only the files
# that the guide tells to copy, and reach Central Packstation through the published port of the host.
# After a failure, the log is in dist/compose.log, or dist/compose-alone.log.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
# shellcheck source=scripts/deployment-checks.sh
. scripts/deployment-checks.sh

IMAGE=${IMAGE:?set it to the image to test}
ENGINE=${ENGINE:-podman}
mode=${1:-together}
COMPOSE_IMAGE=docker.io/docker/compose-bin:v5.8.1
DEX=ghcr.io/dexidp/dex:v2.46.1

name=packstation-compose-$$
dir=$(mktemp -d)
service=
watcher=
workers= # those that are projects of their own
paused= # a container
compose=(false) # until it is there
log=$PWD/dist/compose.log
[ "$mode" = together ] || log=$PWD/dist/compose-$mode.log
mkdir -p dist

c() { (cd "$dir/site" && "${compose[@]}" --progress quiet "$@"); }
container() { c ps -a -q "$1"; }
sql() { c exec -T database psql -At packstation -c "$1"; }
w() { # number of the worker, then the command
  (cd "$dir/host-$1/site" && "${compose[@]}" --progress quiet "${@:2}")
}
cleanup() {
  status=$?
  trap '' TERM INT
  if [ "$status" != 0 ]; then
    c logs --no-color >"$log" 2>&1 || true
    c ps -a >&2 || true
    for n in $workers; do
      w "$n" logs --no-color >>"$log" 2>&1 || true
      w "$n" ps -a >&2 || true
    done
    echo "the logs of the containers are in ${log#"$root/"}" >&2
    [ -z "${CI:-}" ] || cat "$log" >&2 # the file is gone with the runner
  fi
  [ -z "$watcher" ] || kill "$watcher" 2>/dev/null || true
  [ -z "$paused" ] || "$ENGINE" unpause "$paused" >/dev/null || true
  for n in $workers; do
    w "$n" down -v -t 1 >/dev/null 2>&1 || echo "cannot remove the containers of $name-worker-$n" >&2
  done
  [ ! -d "$dir/install/site" ] || (cd "$dir/install/site" && COMPOSE_PROJECT_NAME=$name-install "${compose[@]}" down -v -t 1 >/dev/null 2>&1) || true
  c down -v -t 1 >/dev/null 2>&1 || echo "cannot remove the containers of $name" >&2
  "$ENGINE" rmi "localhost/scanner-clamav:$name" >/dev/null 2>&1 || true
  [ -z "$service" ] || kill "$service"
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT

compile_scan
if [ "$ENGINE" = podman ] && [ -z "${DOCKER_HOST:-}" ]; then
  setsid podman system service --time 0 "unix://$dir/podman.sock" & # Ctrl+C must not end it before the cleanup
  service=$!
  until [ -S "$dir/podman.sock" ]; do sleep 0.1; done
  export DOCKER_HOST=unix://$dir/podman.sock
fi

if [ -z "${COMPOSE:-}" ]; then
  id=$("$ENGINE" create "$COMPOSE_IMAGE" /none)
  "$ENGINE" cp "$id:/docker-compose" "$dir/docker-compose"
  "$ENGINE" rm "$id" >/dev/null
fi
read -ra compose <<<"${COMPOSE:-$dir/docker-compose}"

# The guide starts Central Packstation with one file, and then adds the worker with both. Another name would mean other volumes.
project() { env -u COMPOSE_PROJECT_NAME PACKSTATION_IMAGE=x PACKSTATION_CENTRAL_URL=x "${compose[@]}" "$@" config --format json | python3 -c 'import json, sys; print(json.load(sys.stdin)["name"])'; }
central_only=$(project -f deploy/compose/compose.central.yaml) both=$(project -f deploy/compose/compose.central.yaml -f deploy/compose/compose.worker.yaml)
[ "$central_only" = "$both" ] || fail "with the worker, the project has the name $both and not $central_only"

# With SELinux, a container can read a file of the host only with a label, and Compose sets none for "secrets" or without create_host_path.
unlabeled=$(PACKSTATION_IMAGE=x PACKSTATION_CENTRAL_URL=x "${compose[@]}" -f deploy/compose/compose.central.yaml -f deploy/compose/compose.worker.yaml config --format json | python3 -c '
import json, sys
for name, s in json.load(sys.stdin)["services"].items():
    for m in s.get("secrets", []) + [v for v in s.get("volumes", []) if v["type"] == "bind"]:
        b = m.get("bind", {})
        if b.get("selinux") != "z" or b.get("create_host_path") is False: print(name, m["source"])')
[ -z "$unlabeled" ] || fail "no label for SELinux: $unlabeled"

# What the guide tells to prepare
cp -r deploy "$dir/deploy"
cd "$dir"
prepare http://dex:5556/dex
setting PACKSTATION_IMAGE "$IMAGE"
setting COMPOSE_PROJECT_NAME "$name"
setting CLAMAV_MAX_SCAN_TIME 1300000
cat >compose.yaml <<TEXT
services:
  nginx:
    volumes: ["../../site/nginx.conf:/etc/nginx/conf.d/default.conf:ro,z"]
  dex:
    image: $DEX
    command: dex serve /etc/dex/config.yaml
    networks: [public]
    ports: ["127.0.0.1::5556"]
    volumes: ["../../site/dex.yaml:/etc/dex/config.yaml:ro,z"]
TEXT

if [ "$mode" = alone ]; then
  parts central
  # Packstation on this host, without a worker. Another port than 9443, which can be in use here.
  host=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
  worker_port=$((port - 10000))
  printf '  central:\n    ports: ["%s:%s:9443"]\n' "$host" "$worker_port" >>compose.yaml
  c up -d dex
else
  parts central worker
  no_downloads '' >>compose.yaml
  c up -d worker # without its join token
  sleep 1
  c logs worker >"$dir/out" 2>&1
  grep -q PACKSTATION_WORKER_JOIN_TOKEN_FILE "$dir/out" || fail "the worker does not miss its join token: $(cat "$dir/out")"
  c stop -t 1 worker
  c up -d dex clamav # ClamAV loads its signatures meanwhile
fi
c run --rm central init --admin-group research/admins
c run --rm central grant --role submitter --group research
allow_old_signatures
c up -d nginx
dex=http://$(c port dex 5556)/dex
ready
c stop -t 10 nginx central
c start central nginx
ready
echo "ok    central starts at the first try, also after a stop"

if [ "$ENGINE" = podman ]; then
  # After a restart of the host, podman-restart.service starts what has the policy "always", and knows no order.
  always() { podman ps -a -q --filter "label=com.docker.compose.project=$name" --filter "label=com.docker.compose.service=$1" --filter restart-policy=always; }
  c stop -t 10 nginx central database
  for s in nginx central database; do
    [ -n "$(always "$s")" ] || fail "podman-restart.service does not start $s"
    podman start "$(always "$s")" >/dev/null
    sleep 1
  done
  [ -z "$(always migrate)" ] || fail "podman-restart.service starts migrate"
  answers
  echo "ok    the containers start after a restart of the host, in any order"
fi
if [ "$mode" = alone ]; then
  # shellcheck source=scripts/test-compose-alone.sh
  . "$root/scripts/test-compose-alone.sh"
  exit 0
fi

read -r _ join <<<"$(register scanner-1)"
echo "$join" >secrets/worker/join-token
c up -d worker

check_addresses
for s in nginx central migrate database worker gate scanner-clamav clamav signatures; do check_locked "$s"; done

# Only migrate can log in as the owner.
! c run --rm -T --no-deps -e PACKSTATION_DATABASE_MIGRATION_URL='postgres://packstation_owner@/packstation?host=/run/postgresql' central migrate 2>"$dir/out" ||
  fail "central can log in as the owner of the database"
grep -q 'Peer authentication failed for user "packstation_owner"' "$dir/out" || fail "central as the owner: $(cat "$dir/out")"
echo "ok    central cannot log in as the owner of the database"

# What can be reached. Each part also has targets that it must reach, or the others say nothing.
clamav_image=$("$ENGINE" inspect "$(c ps -q clamav)" --format '{{.Image}}')
inside() { "$ENGINE" run --rm --network "container:$(c ps -q "$1")" --entrypoint "$2" "$clamav_image" "${@:3}"; }
central=$("$ENGINE" inspect "$(c ps -q central)" --format "{{(index .NetworkSettings.Networks \"${name}_central\").IPAddress}}")
central_public=$("$ENGINE" inspect "$(c ps -q central)" --format "{{(index .NetworkSettings.Networks \"${name}_public\").IPAddress}}")
[ -n "$central" ] && [ -n "$central_public" ] || fail "central has no address"
targets=(127.0.0.1:8000 clamav:8000 gate:9443 central:9443 "$central:9443" "$central_public:9443" "$central:8080" database:5432 dex:5556 1.1.1.1:443)
found=$(reached clamav "${targets[@]}")
[ "$found" = "127.0.0.1:8000 clamav:8000" ] || fail "ClamAV reaches $found"
found=$(reached worker "${targets[@]}")
[ "$found" = "clamav:8000 gate:9443" ] || fail "the worker reaches $found"
found=$(reached gate central:9443)
[ "$found" = central:9443 ] || fail "the gate does not reach central"
outside_names "${name}_scan" "${name}_gate"
gate_buffers
nginx_memory
scan_time
slow_clients
echo "ok    ClamAV reaches nothing, and the worker only the gate and ClamAV"
scan

c up -d --force-recreate --no-deps central
answers
scan clean
echo "ok    the worker goes on with a new container of central"

# As after an update. ClamAV would take longer, and has no part in it.
slow_upload c up -d --force-recreate nginx central database
answers
echo "ok    an update waits for a running upload"
# With Docker, only the label tells Compose that the program in the volume is another one. With Podman before 5.4, Compose replaces
# them anyway: Podman reports the name of a network as its ID, so Compose finds each container in the wrong network.
before=$(container clamav)
"$ENGINE" tag "$("$ENGINE" inspect "$(container scanner-clamav)" --format '{{.Image}}')" "localhost/scanner-clamav:$name"
setting SCANNER_CLAMAV_IMAGE "localhost/scanner-clamav:$name"
c up -d clamav
[ "$(container clamav)" != "$before" ] || fail "ClamAV goes on with the old version of scanner-clamav"
echo "ok    ClamAV starts again with a new image of scanner-clamav"
diff -r "$root/deploy" "$dir/deploy" || fail "the test has changed a file that an update replaces"

# With the join token of install.sh, the worker joins. ClamAV has no part in that.
c stop -t 1 >/dev/null
(
  mkdir "$dir/bin"
  printf '#!/bin/sh\nshift\nexec %s --progress quiet "$@"\n' "${compose[*]}" >"$dir/bin/docker"
  chmod 755 "$dir/bin/docker"
  export COMPOSE_PROJECT_NAME=$name-install PATH=$dir/bin:$PATH
  installs
  docker compose up -d --no-deps --wait database
  docker compose up -d --no-deps central gate worker
  for _ in {1..60}; do
    found=$(docker compose exec -T database psql -At packstation -c "SELECT count(*) FROM components WHERE name = 'scanner-1' AND joined_at IS NOT NULL")
    [ "$found" = 0 ] || break
    sleep 0.5
  done
  [ "$found" = 1 ] || fail "the worker does not join: $(docker compose logs worker 2>&1 | tail -3)"
)
echo "ok    install.sh sets up Packstation once, and the worker joins"
