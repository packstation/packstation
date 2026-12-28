#!/usr/bin/env bash
# Tests logins to PostgreSQL without a password: with client certificates over TLS, and over a Unix socket.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=docker.io/library/postgres:17.11-alpine

id=
dir=$(mktemp -d)
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null; podman unshare rm -rf "$dir"' EXIT
trap 'exit 1' TERM INT

${GO:-go} build -o "$dir/packstation" ./cmd/packstation

mkdir -m 755 "$dir/server" "$dir/init"
mkdir -m 777 "$dir/socket"
sign() { # name, subject alternative name
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/$1.key" -subj "/CN=$1" 2>/dev/null |
    openssl x509 -req -days 1 -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -extfile <(echo "$2") -out "$dir/$1.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -keyout "$dir/ca.key" -out "$dir/ca.pem" -subj "/CN=test CA" 2>/dev/null
sign server "subjectAltName=DNS:localhost"
sign packstation "extendedKeyUsage=clientAuth"
sign packstation_owner "extendedKeyUsage=clientAuth"
cp "$dir/server.pem" "$dir/server.key" "$dir/ca.pem" "$dir/server/"
chmod 644 "$dir/server/"*

cat >"$dir/init/setup.sh" <<'IN'
set -e
cp /server/* "$PGDATA/"
chmod 600 "$PGDATA/server.key"
cat >"$PGDATA/pg_hba.conf" <<'HBA'
local   all  postgres  trust
local   all  all       peer map=packstation
hostssl all  all       all cert
HBA
# Without root, podman shows the user of the host as root in the container.
printf '%s\n' 'packstation root packstation' 'packstation root packstation_owner' >"$PGDATA/pg_ident.conf"
printf '%s\n' 'ssl = on' "ssl_cert_file = 'server.pem'" "ssl_key_file = 'server.key'" "ssl_ca_file = 'ca.pem'" >>"$PGDATA/postgresql.conf"
psql -v ON_ERROR_STOP=1 -U postgres -c 'CREATE ROLE packstation_owner LOGIN' -c 'CREATE ROLE packstation LOGIN' \
  -c 'CREATE DATABASE by_certificate OWNER packstation_owner' -c 'CREATE DATABASE by_socket OWNER packstation_owner'
IN
chmod 755 "$dir/init/setup.sh"

id=$(podman run -d -p 127.0.0.1::5432 --memory 1g --tmpfs /var/lib/postgresql/data:size=400m -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$dir/server:/server:ro,z" -v "$dir/init:/docker-entrypoint-initdb.d:ro,z" -v "$dir/socket:/var/run/postgresql:z" "$SERVER" -c fsync=off)
tries=0
until podman exec "$id" pg_isready -q -h 127.0.0.1 -U postgres; do
  [ $((tries += 1)) -le 60 ] || { podman logs "$id" >&2; echo "PostgreSQL does not start" >&2; exit 1; }
  sleep 0.5
done
port=$(podman port "$id" 5432/tcp)
port=${port##*:}

failed=0
check() { # name, URL of the server, URL of the owner
  if PACKSTATION_DATABASE_URL=$2 PACKSTATION_DATABASE_MIGRATION_URL=$3 "$dir/packstation" migrate &&
    PACKSTATION_DATABASE_URL=$2 "$dir/packstation" init --admin-group test >/dev/null; then
    echo "ok    $1"
  else
    echo "FAIL  $1"
    failed=1
  fi
}
refused() { # name, URL, text of the error
  local out
  if out=$(PACKSTATION_DATABASE_URL=$2 "$dir/packstation" init --admin-group test 2>&1) || ! grep -q "$3" <<<"$out"; then
    echo "FAIL  $1: $out"
    failed=1
  else
    echo "ok    $1"
  fi
}
tls="localhost:$port/by_certificate?sslmode=verify-full&sslrootcert=$dir/ca.pem"
key() { echo "&sslcert=$dir/$1.pem&sslkey=$dir/$1.key"; }
check "client certificate" "postgres://packstation@$tls$(key packstation)" "postgres://packstation_owner@$tls$(key packstation_owner)"
check "Unix socket" "postgres://packstation@/by_socket?host=$dir/socket" "postgres://packstation_owner@/by_socket?host=$dir/socket"
refused "no certificate" "postgres://packstation@$tls" "certificate"
refused "certificate of another user" "postgres://packstation@$tls$(key packstation_owner)" "certificate authentication failed"
exit "$failed"
