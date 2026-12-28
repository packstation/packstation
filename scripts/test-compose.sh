#!/usr/bin/env bash
# Starts the files in deploy/compose with the container image, scans files, and checks what the containers can reach.
# Compose comes from an image, unless COMPOSE is another command, for example "docker compose". ENGINE is podman or docker.
# With the argument "alone", there are two workers, each a project of its own, as on other hosts. They have only the files
# that the guide tells to copy, and reach the main instance through the published port of the host.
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

files=(-f "$dir/deploy/compose/compose.main.yaml" -f "$dir/deploy/compose/test.yaml")
[ "$mode" = alone ] || files+=(-f "$dir/deploy/compose/compose.worker.yaml" -f "$dir/deploy/compose/test-worker.yaml")
c() { PACKSTATION_IMAGE=$IMAGE PACKSTATION_WORKER_URL=https://main:9443 "${compose[@]}" --progress quiet -p "$name" "${files[@]}" "$@"; }
container() { c ps -a -q "$1"; }
sql() { c exec -T database psql -At packstation -c "$1"; }
w() { # number of the worker, then the command. The file .env has the name of the project.
  (cd "$dir/host-$1/deploy/compose" && "${compose[@]}" --progress quiet -f compose.worker.yaml -f test-worker.yaml "${@:2}")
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
  c down -v -t 1 >/dev/null 2>&1 || echo "cannot remove the containers of $name" >&2
  [ -z "$service" ] || kill "$service"
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT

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

# The guide starts the main instance with one file, and then adds the worker with both. Another name would mean other volumes.
project() { env -u COMPOSE_PROJECT_NAME PACKSTATION_IMAGE=x PACKSTATION_WORKER_URL=x "${compose[@]}" "$@" config --format json | python3 -c 'import json, sys; print(json.load(sys.stdin)["name"])'; }
main_only=$(project -f deploy/compose/compose.main.yaml) both=$(project -f deploy/compose/compose.main.yaml -f deploy/compose/compose.worker.yaml)
[ "$main_only" = "$both" ] || fail "with the worker, the project has the name $both and not $main_only"

# What the guide tells to prepare
cp -r deploy "$dir/deploy"
cd "$dir/deploy/compose"
prepare http://dex:5556/dex
cat >test-worker.yaml <<'TEXT'
services:
  signatures:
    entrypoint: [sh, -c, "cp /etc/clamav/packstation.* /var/lib/clamav/ && exec sleep infinity"]
    stop_signal: SIGKILL
TEXT
cat >test.yaml <<TEXT
services:
  dex:
    image: $DEX
    command: dex serve /etc/dex/config.yaml
    networks: [public]
    ports: ["127.0.0.1::5556"]
    volumes: ["./dex.yaml:/etc/dex/config.yaml:ro,z"]
TEXT

if [ "$mode" = alone ]; then
  # Packstation on this host, without a worker. Another port than 9443, which can be in use here.
  host=$(ip route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
  worker_port=$((port - 10000))
  sed -i "s/# ports: \\[\"10.0.0.5:9443:/ports: [\"$host:$worker_port:/" compose.main.yaml
  grep -q "^    ports: \\[\"$host:$worker_port:9443\"\\]" compose.main.yaml || fail "compose.main.yaml has no port to turn on"
  c up -d dex
else
  # Docker refuses to start it, and with Podman, the worker itself stops.
  c up -d worker 2>"$dir/out" || true
  sleep 1
  c logs worker >>"$dir/out" 2>&1 || true
  grep -qE 'PACKSTATION_WORKER_JOIN_TOKEN_FILE|secrets/join-token' "$dir/out" || fail "the worker does not miss its join token: $(cat "$dir/out")"
  c rm -f -s worker >/dev/null 2>&1
  [ ! -d secrets/join-token ] || rmdir secrets/join-token
  echo later >secrets/join-token
  c up -d dex clamav # ClamAV loads its signatures meanwhile
fi
c run --rm main init --admin-group research/admins
c run --rm main grant --role submitter --group research
allow_old_signatures
c up -d nginx
dex=http://$(c port dex 5556)/dex
ready
c stop -t 10 nginx main
c start main nginx
ready
echo "ok    main starts at the first try, also after a stop"

if [ "$ENGINE" = podman ]; then
  # After a restart of the host, podman-restart.service starts what has the policy "always", and knows no order.
  always() { podman ps -a -q --filter "label=com.docker.compose.project=$name" --filter "label=com.docker.compose.service=$1" --filter restart-policy=always; }
  c stop -t 10 nginx main database
  for s in nginx main database; do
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
echo "$join" >secrets/join-token
c up -d worker

check_addresses
for s in nginx main migrate database worker clamav signatures; do check_locked "$s"; done

# Only migrate can log in as the owner.
! c run --rm -T --no-deps -e PACKSTATION_DATABASE_MIGRATION_URL='postgres://packstation_owner@/packstation?host=/run/postgresql' main migrate 2>"$dir/out" ||
  fail "main can log in as the owner of the database"
grep -q 'Peer authentication failed for user "packstation_owner"' "$dir/out" || fail "main as the owner: $(cat "$dir/out")"
echo "ok    main cannot log in as the owner of the database"

# What can be reached. The first line of each part must work, or the others say nothing.
reach() { c exec -T clamav nc -z -w 2 "$1" "$2" >/dev/null 2>&1; }
main=$("$ENGINE" inspect "$(c ps -q main)" --format "{{(index .NetworkSettings.Networks \"${name}_main\").IPAddress}}")
[ -n "$main" ] || fail "main has no address for the worker"
c exec -T clamav nc -z -w 2 127.0.0.1 3310 || fail "ClamAV does not answer itself"
for target in "$main 9443" "database 5432" "dex 5556" "1.1.1.1 443"; do
  # shellcheck disable=SC2086 # host and port
  ! reach $target || fail "ClamAV can reach $target"
done
outside_names "$(c ps -q signatures)" "$(c ps -q clamav)" "${name}_scan"
echo "ok    ClamAV reaches neither the main instance, the database nor the internet"
scan
