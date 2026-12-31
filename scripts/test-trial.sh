#!/usr/bin/env bash
# Starts the trial of docs/getting-started.md with the container image, twice. ENGINE is podman or docker, and Compose comes from
# an image. It needs port 8443. After a failure, the log is in dist/trial.log.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
# shellcheck source=scripts/deployment-checks.sh
. scripts/deployment-checks.sh

export PACKSTATION_IMAGE=${IMAGE:?set it to the image to test}
export COMPOSE_PROJECT_NAME=packstation-trial-$$
ENGINE=${ENGINE:-podman}
COMPOSE_IMAGE=docker.io/docker/compose-bin:v5.8.1
dir=$(mktemp -d)
service=
mkdir -p dist

c() { (cd "$dir/site" && "$dir/docker-compose" --progress quiet "$@"); }
cleanup() {
  status=$?
  trap '' TERM INT
  if [ "$status" != 0 ]; then
    c logs --no-color >dist/trial.log 2>&1 || true
    c ps -a >&2 || true
    echo "the logs of the containers are in dist/trial.log" >&2
    [ -z "${CI:-}" ] || cat dist/trial.log >&2 # the file is gone with the runner
  fi
  c down -v -t 1 >/dev/null 2>&1 || echo "cannot remove the containers of $COMPOSE_PROJECT_NAME" >&2
  [ -z "$service" ] || kill "$service"
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT

[ -z "$(open_on 8443)" ] || fail "port 8443 is in use"
if [ "$ENGINE" = podman ] && [ -z "${DOCKER_HOST:-}" ]; then
  setsid podman system service --time 0 "unix://$dir/podman.sock" & # Ctrl+C must not end it before the cleanup
  service=$!
  until [ -S "$dir/podman.sock" ]; do sleep 0.1; done
  export DOCKER_HOST=unix://$dir/podman.sock
fi
id=$("$ENGINE" create "$COMPOSE_IMAGE" /none)
"$ENGINE" cp "$id:/docker-compose" "$dir/docker-compose"
"$ENGINE" rm "$id" >/dev/null

# As in the guide. For the test: only the new signatures, which take a third of the memory, and no downloads
cp -r deploy "$dir/deploy"
cp -r "$dir/deploy/trial" "$dir/site"
(cd "$dir/site" && own_scanner_clamav && no_downloads "$only_new" >>compose.yaml)

setup_code() { c logs --no-log-prefix init | sed -n 's/^setup code: //p' | tail -1; }
wait_for() { # seconds, what, command
  local end=$((SECONDS + $1))
  until "${@:3}" >/dev/null 2>&1; do
    [ $SECONDS -lt $end ] || fail "waited too long: $2"
    sleep 0.5
  done
}
page() { curl -fsS --cacert "$dir/trial.crt" "https://localhost:8443/$1"; }
works() { c logs worker | grep 'the scanner works'; }

c up -d
first=$(setup_code)
[ -n "$first" ] || fail "no setup code: $(c logs init)"
c cp central:/var/lib/packstation/keys/trial.crt "$dir/trial.crt"
wait_for 60 "Packstation answers with its certificate" page readyz
page setup | grep -i 'setup code' >/dev/null || fail "/setup does not ask for the setup code"
[ "$(open_on 8443)" = 127.0.0.1 ] || fail "the port is open on $(open_on 8443), not only on 127.0.0.1"
wait_for 180 "the scanner works" works
echo "ok    the trial starts, with a setup code, a certificate and a worker"

c up -d
second=$(setup_code)
[ -n "$second" ] && [ "$second" != "$first" ] || fail "no new setup code after another docker compose up: $(c logs init)"
c down
c up -d
wait_for 60 "Packstation answers with the same certificate" page readyz
found=$(c exec -T database psql -At packstation -c "SELECT concat_ws(' ', (SELECT count(*) FROM components), (SELECT count(*) FROM local_users))")
[ "$found" = "1 1" ] || fail "after the second start, there are this many workers and users: $found"
wait_for 180 "the scanner works after the second start" works
diff -r "$root/deploy" "$dir/deploy" || fail "the trial has changed a file that an update replaces"
echo "ok    a second start keeps everything, and creates a new setup code"
