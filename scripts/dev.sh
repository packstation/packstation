#!/usr/bin/env bash
# Runs dist/packstation with PostgreSQL and an identity provider in containers. Ctrl+C stops all of them.
# For development only: the passwords are public. PORT changes the port of the API.
# LDAP=activeDirectory (Samba) or LDAP=other (OpenLDAP) adds a directory with the same users.
# The database is new on every start. Stored files stay in dist/dev, where nothing refers to them any more.
set -euo pipefail
cd "$(dirname "$0")/.."

POSTGRES=$(scripts/image.sh postgres)
DEX=ghcr.io/dexidp/dex:v2.46.1
port=${PORT:-8080}
case ${LDAP:-} in
  "") ldap= ;;
  activeDirectory) ldap=samba search=search@example.test ;;
  other) ldap=openldap search=cn=search,dc=example,dc=test ;;
  *) echo "set LDAP to activeDirectory or other" >&2; exit 1 ;;
esac
url=https://localhost:$port
dir=$PWD/dist/dev
info=$dir/running.env # for scripts/token.sh, empty while nothing runs

free() { python3 -c 'import socket, sys; s = socket.socket(); s.bind(("127.0.0.1", int(sys.argv[1]))); print(s.getsockname()[1])' "$1" 2>/dev/null; }

mkdir -p "$dir/quarantine" "$dir/release"
for name in packstation-dev-db packstation-dev-dex packstation-dev-ldap; do
  pid=$(podman inspect --format '{{index .Config.Labels "dev.pid"}}' "$name" 2>/dev/null || true)
  if [[ "$pid" =~ ^[0-9]+$ && "$(ps -o args= -p "$pid" 2>/dev/null)" == *dev.sh* ]]; then
    echo "make dev is already running, as process $pid" >&2
    exit 1
  fi
  podman rm -f -v -t 1 "$name" >/dev/null 2>&1 || true # left over, for example after a reboot
done
free "$port" >/dev/null || { echo "port $port is in use, choose another one: make dev PORT=8090" >&2; exit 1; }
dex_port=$(free 0) # the address is part of every token, so it has to be known before Dex starts

ids=()
server=
cleanup() {
  trap '' INT TERM # a second Ctrl+C would leave containers behind
  [ -z "$server" ] || { kill "$server" 2>/dev/null && wait "$server"; } || true
  : >"$info"
  [ ${#ids[@]} -gt 0 ] || return 0
  set -m # Podman ends at a Ctrl+C even if this script ignores it, so it gets a process group of its own
  podman rm -f -v -t 1 "${ids[@]}" >/dev/null &
  wait $!
}
trap cleanup EXIT
trap 'exit 0' INT TERM

wait_for() { # name, container, command
  local name=$1 id=$2 tries=0
  shift 2
  until "$@" </dev/null >/dev/null 2>&1; do
    [ $((tries += 1)) -le "${TRIES:-60}" ] || { podman logs --tail 15 "$id" >&2; echo "$name does not start" >&2; exit 1; }
    sleep 0.5
  done
}

export PACKSTATION_OIDC_ISSUER="http://127.0.0.1:$dex_port/dex"
sed -e "s#^issuer: .*#issuer: $PACKSTATION_OIDC_ISSUER#" -e "s#\"https://packstation.example/sign-in/callback\"#\"$url/sign-in/callback\"#" scripts/dex.yaml >"$dir/dex.yaml"

# Browsers accept the session cookie only over HTTPS. The certificate stays the same for a month, so that a browser
# asks only once whether to trust it.
if ! openssl x509 -in "$dir/tls.crt" -noout -checkend 86400 >/dev/null 2>&1; then
  (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 30 -subj "/CN=Packstation make dev" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout "$dir/tls.key" -out "$dir/tls.crt" 2>/dev/null) || {
    echo "cannot create a certificate, is openssl installed?" >&2
    exit 1
  }
fi

ids+=("$(podman run -d --rm --name packstation-dev-db --memory 1g --label dev.pid=$$ -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=dev "$POSTGRES" -c fsync=off)")
ids+=("$(podman run -d --rm --name packstation-dev-dex --memory 256m --label dev.pid=$$ -p "127.0.0.1:$dex_port:5556" -v "$dir/dex.yaml:/etc/dex/config.yaml:ro,z" "$DEX" dex serve /etc/dex/config.yaml)")
# Over TCP: while the image sets itself up, the server listens on its socket only.
wait_for PostgreSQL packstation-dev-db podman exec packstation-dev-db pg_isready -q -h 127.0.0.1 -U postgres
wait_for Dex packstation-dev-dex curl -fs "$PACKSTATION_OIDC_ISSUER/.well-known/openid-configuration"

podman exec -i packstation-dev-db psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres <<'SQL'
CREATE ROLE packstation_owner LOGIN PASSWORD 'dev';
CREATE ROLE packstation LOGIN PASSWORD 'dev';
CREATE DATABASE packstation OWNER packstation_owner;
SQL
address=$(podman port packstation-dev-db 5432/tcp)
export PACKSTATION_DATABASE_URL="postgres://packstation:dev@$address/packstation?sslmode=disable"
export PACKSTATION_LISTEN="127.0.0.1:$port" PACKSTATION_OIDC_ALLOW_HTTP=true PACKSTATION_OIDC_API_AUDIENCES=packstation
export PACKSTATION_TLS_CERT_FILE="$dir/tls.crt" PACKSTATION_TLS_KEY_FILE="$dir/tls.key" PACKSTATION_UI_PUBLIC_URL="$url"
export PACKSTATION_OIDC_CLIENT_ID=ui PACKSTATION_OIDC_CLIENT_SECRET=ui-secret
export PACKSTATION_OIDC_SCOPES=openid,profile,email,groups,offline_access,audience:server:client_id:packstation
export PACKSTATION_LOCAL_ENABLED=true
export PACKSTATION_QUARANTINE_PATH="$dir/quarantine" PACKSTATION_RELEASE_PATH="$dir/release" PACKSTATION_KEYS_DIR="$dir/keys" PACKSTATION_INTERNAL_LISTEN="127.0.0.1:$(free 0)"

PACKSTATION_DATABASE_MIGRATION_URL="postgres://packstation_owner:dev@$address/packstation?sslmode=disable" dist/packstation migrate
dist/packstation init --admin-group research/admins
dist/packstation grant --role releaser --group research/releasers
dist/packstation grant --role submitter --group research

if [ -n "$ldap" ]; then
  ldap_password=Password-1 # Active Directory refuses a simple one
  mkdir -p "$dir/ldap"
  cp "$dir/tls.crt" "$dir/ldap/ca.pem"; cp "$dir/tls.crt" "$dir/ldap/cert.pem"; cp "$dir/tls.key" "$dir/ldap/key.pem"
  echo "$ldap_password" >"$dir/ldap-password"
  podman build -q -t localhost/packstation-test-ldap -f scripts/ldap/Containerfile scripts/ldap >/dev/null
  ids+=("$(podman run -d --rm --name packstation-dev-ldap --hostname dc1 --memory 1g --label dev.pid=$$ -p 127.0.0.1::636 -v "$dir/ldap:/tls:ro,z" localhost/packstation-test-ldap sh "/$ldap.sh" "$ldap_password" users)")
  ldap_address=$(podman port packstation-dev-ldap 636/tcp)
  TRIES=480 wait_for "the directory" packstation-dev-ldap openssl s_client -connect "$ldap_address" -CAfile "$dir/tls.crt" -verify_return_error
  cat >"$dir/packstation.yaml" <<YAML
auth:
  oidc: {everyone: true}
  ldap:
    type: $LDAP
    addresses: ["ldaps://localhost:${ldap_address##*:}"]
    searchAccount: $search
    searchPasswordFile: $dir/ldap-password
    baseDn: dc=example,dc=test
    everyone: true
YAML
  export PACKSTATION_CONFIG="$dir/packstation.yaml" SSL_CERT_FILE="$dir/tls.crt"
  group() { # name: prints its permanent ID
    if [ "$ldap" = samba ]; then
      podman exec packstation-dev-ldap samba-tool group show "$1" --attributes=objectSid | sed -n 's/^objectSid: //p'
    else
      podman exec packstation-dev-ldap slapcat -f /tmp/slapd.conf -a "(cn=$1)" | sed -n 's/^entryUUID: //p'
    fi
  }
  dist/packstation grant --role admin --group "ldap:$(group admins)"
  dist/packstation grant --role releaser --group "ldap:$(group releasers)"
  dist/packstation grant --role submitter --group "ldap:$(group research)" --group-name "research in the directory" # the other name is taken
fi

echo "issuer=$PACKSTATION_OIDC_ISSUER" >"$info"
cat <<TEXT

API:      $url
Sign in:  $url/sign-in with ada@example.org (admin), rob@example.org (releaser) or uma@example.org (submitter)
          Password: password. The browser warns about the certificate, because it was made on this computer.
${ldap:+Directory: ada, rob or uma with the password $ldap_password. For an outage: podman pause packstation-dev-ldap
}Example:  curl --cacert dist/dev/tls.crt -H "Authorization: Bearer \$(make -s token WHO=uma)" $url/api/v1/me
Database: podman exec -it packstation-dev-db psql -U postgres packstation

Press Ctrl+C to stop. The next start begins with an empty database.

TEXT
dist/packstation serve &
server=$!
wait "$server"
