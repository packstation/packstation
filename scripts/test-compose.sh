#!/usr/bin/env bash
# Starts the files in deploy/compose with the container image, scans files, and checks what the containers can reach.
# Compose comes from an image, unless COMPOSE is another command, for example "docker compose". ENGINE is podman or docker.
# With the argument "alone", there are two workers, each a project of its own, as on other hosts. They have only the files
# that the guide tells to copy, and reach the main instance through the published port of the host.
# After a failure, the log is in dist/compose.log, or dist/compose-alone.log.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD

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
fail() { echo "FAIL  $*" >&2; exit 1; }

outside_names() { # the containers of the updates and of ClamAV, the network of ClamAV
  local gateway
  gateway=$("$ENGINE" network inspect "$3" | sed -n 's/.*"gateway": "\([0-9.]*\)".*/\1/Ip' | head -1)
  [ -n "$gateway" ] || fail "the network $3 has no gateway"
  "$ENGINE" exec "$1" nslookup database.clamav.net >/dev/null 2>&1 || fail "the updates cannot look up the servers with the signatures"
  # Podman has a name server at the gateway, which also answers a program that does not read resolv.conf.
  ! "$ENGINE" exec "$2" nslookup database.clamav.net >/dev/null 2>&1 || fail "ClamAV can look up names of the internet"
  ! "$ENGINE" exec "$2" nslookup database.clamav.net "$gateway" >/dev/null 2>&1 || fail "ClamAV can look up names of the internet at $gateway"
  echo "ok    ClamAV cannot look up names of the internet"
}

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

# What the guide tells to prepare
cp -r deploy "$dir/deploy"
cd "$dir/deploy/compose"
mkdir -m 700 secrets
mkdir secrets/tls
openssl rand -base64 32 >secrets/local-key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout secrets/tls/tls.key -out secrets/tls/tls.crt \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
chmod 644 secrets/local-key secrets/tls/*

# For the test: other ports, an identity provider for tokens, and no downloads of signatures
sed 's#^issuer: .*#issuer: http://dex:5556/dex#' "$root/scripts/dex.yaml" >dex.yaml
port=$((20000 + $$ % 10000))
sed -i "s/listen 443/listen $port/; s/listen \[::\]:443/listen [::]:$port/" ../nginx.conf
chmod 755 "$dir" && chmod 644 dex.yaml
cat >>packstation.yaml <<'TEXT'
  oidc:
    issuer: http://dex:5556/dex
    apiAudiences: [packstation]
    allowHttp: true
uploads:
  minFreeBytes: 0
TEXT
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
# The signatures in the image are as old as the image.
c exec -T database psql -q packstation -c "INSERT INTO policy_versions (version, document) SELECT version + 1, regexp_replace(document, 'maxSignatureAge: [0-9]+h', 'maxSignatureAge: 87600h') FROM policy_versions"
c up -d nginx
export CURL_CA_BUNDLE=$PWD/secrets/tls/tls.crt SSL_CERT_FILE=$PWD/secrets/tls/tls.crt
url=https://localhost:$port
dex=http://$(c port dex 5556)/dex
ready() {
  local tries=0
  until curl -fs --fail-early "$url/readyz" "$dex/.well-known/openid-configuration" >/dev/null; do
    [ $((tries += 1)) -le 60 ] || fail "the main instance is not ready"
    sleep 0.5
  done
  # If it cannot open its socket, it is started again, and then it can work by luck.
  [ "$("$ENGINE" inspect "$(c ps -q main)" --format '{{.RestartCount}}')" = 0 ] || fail "main needed another start: $(c logs main 2>&1 | grep 'error:')"
}
ready
c stop -t 10 nginx main
c start main nginx
ready
echo "ok    main starts at the first try, also after a stop"
token() { # person
  curl -fsS -u cli:cli-secret "$dex/token" -d grant_type=password -d "username=$1@example.org" -d password=password \
    --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
}
register() { # name; prints the ID and the join token
  curl -fsS -H "Authorization: Bearer $(token ada)" -H 'Content-Type: application/json' "$url/api/v1/components" \
    -d "{\"kind\": \"worker\", \"name\": \"$1\", \"scanners\": [\"clamav\"]}" |
    python3 -c 'import json, sys; a = json.load(sys.stdin); print(a["id"], a["join_token"]["value"])'
}
scan() { # name of the part of the test, or all
  (cd "$root" && PACKSTATION_E2E_URL=$url PACKSTATION_E2E_TOKEN=$(token uma) ${GO:-go} test -count=1 -v -run "TestScan${1:+/^$1\$}" ./test/e2e)
}

if [ "$mode" = alone ]; then
  # shellcheck source=scripts/test-compose-alone.sh
  . "$root/scripts/test-compose-alone.sh"
  exit 0
fi

read -r _ join <<<"$(register scanner-1)"
echo "$join" >secrets/join-token
c up -d worker

# Each client has its own address, and not the one that it claims.
for ip in 127.0.0.1 127.0.0.2; do
  curl -s -o /dev/null --interface "$ip" --resolve "localhost:$port:127.0.0.1" -H 'X-Forwarded-For: 6.6.6.6' -H "Authorization: Bearer $(token uma)" "$url/api/v1/components"
done
found=$(c exec -T database psql -At packstation -c "SELECT string_agg(host(source_ip::inet), ' ' ORDER BY seq) FROM audit_events WHERE action = 'component.list'") # refused
[ "$found" = "127.0.0.1 127.0.0.2" ] || fail "the clients have the addresses $found"
echo "ok    the addresses of the clients arrive"

# How the containers are locked
for s in nginx main migrate database worker clamav signatures; do
  id=$(c ps -a -q "$s")
  "$ENGINE" inspect "$id" | S=$s JOIN=$join python3 -c '
import json, os, sys
c, s = json.load(sys.stdin)[0], os.environ["S"]
h, user = c["HostConfig"], c["Config"]["User"]
problems = []
if not h["ReadonlyRootfs"]: problems.append("can write to its image")
if not h["CapDrop"] or h.get("CapAdd") or h["Privileged"]: problems.append("has capabilities")
if not any(o.startswith("no-new-privileges") for o in h["SecurityOpt"]): problems.append("can get new privileges")
if user.split(":")[0] in ("", "0", "root"): problems.append("runs as root")
if h["Memory"] <= 0 or not h["PidsLimit"] or h["PidsLimit"] < 0: problems.append("has no limits")
if any((h["PortBindings"] or {}).values()): problems.append("has an open port")
if s in ("main", "worker") and any("BEGIN" in e or os.environ["JOIN"] in e for e in c["Config"]["Env"]): problems.append("has a secret in a variable")
sys.exit(f"{s} " + ", ".join(problems) if problems else 0)' || fail "see above"
  echo "ok    $s is locked"
done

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
