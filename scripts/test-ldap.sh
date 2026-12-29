#!/usr/bin/env bash
# Runs the tests of the directory, of the sign-in and of the start against Samba as an Active Directory domain controller and against OpenLDAP, each in a container.
set -euo pipefail
cd "$(dirname "$0")/.."

password=Only-for-tests-1
dir=$(mktemp -d)
ids=()
trap '[ ${#ids[@]} -eq 0 ] || podman rm -f -v -t 1 "${ids[@]}" >/dev/null; rm -rf "$dir"' EXIT
trap 'exit 1' TERM INT

# The certificate is for the name localhost and not for 127.0.0.1, so a test can use the wrong name.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Test CA" -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=dc1" -keyout "$dir/key.pem" -out "$dir/csr" 2>/dev/null
openssl x509 -req -in "$dir/csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -days 2 -extfile <(echo "subjectAltName=DNS:localhost") -out "$dir/cert.pem" 2>/dev/null
rm "$dir/ca.key" "$dir/csr"
chmod 755 "$dir"; chmod 644 "$dir"/*.pem

podman build -q -t localhost/packstation-test-ldap -f scripts/ldap/Containerfile scripts/ldap >/dev/null
start() { # script, ports
  local script=$1 publish=() port; shift
  for port; do publish+=(-p "127.0.0.1::$port"); done
  ids+=("$(podman run -d "${publish[@]}" --hostname dc1 --memory 1g -v "$dir:/tls:ro,z" localhost/packstation-test-ldap sh "/$script" "$password")")
}
start samba.sh 389 636
start openldap.sh 389 636
address() { local a; a=$(podman port "${ids[$1]}" "$2/tcp"); echo "localhost:${a##*:}"; }
export PACKSTATION_TEST_AD="ldaps://$(address 0 636)" PACKSTATION_TEST_AD_STARTTLS="ldap://$(address 0 389)"
export PACKSTATION_TEST_OPENLDAP="ldaps://$(address 1 636)" PACKSTATION_TEST_OPENLDAP_STARTTLS="ldap://$(address 1 389)"
export PACKSTATION_TEST_LDAP_CA="$dir/ca.pem" PACKSTATION_TEST_LDAP_PASSWORD="$password"

if [ -z "${PACKSTATION_TEST_DATABASE_URL:-}" ]; then # for the sign-in
  ids+=("$(podman run -d -p 127.0.0.1::5432 --memory 1g --tmpfs /var/lib/postgresql/data:size=800m -e POSTGRES_PASSWORD=only-for-tests "$(scripts/image.sh postgres)" -c fsync=off)")
  tries=0
  until podman exec "${ids[2]}" pg_isready -q -h 127.0.0.1 -U postgres; do
    [ $((tries += 1)) -le 60 ] || { podman logs "${ids[2]}" >&2; echo "PostgreSQL does not start" >&2; exit 1; }
    sleep 0.5
  done
  export PACKSTATION_TEST_DATABASE_URL="postgres://postgres:only-for-tests@$(podman port "${ids[2]}" 5432/tcp)/postgres?sslmode=disable"
fi

tries=0
for i in 0 1; do
  a=$(address $i 636)
  until openssl s_client -connect "$a" -CAfile "$dir/ca.pem" -verify_return_error </dev/null >/dev/null 2>&1; do
    [ $((tries += 1)) -le 90 ] && [ "$(podman inspect -f '{{.State.Running}}' "${ids[$i]}")" = true ] || { podman logs "${ids[$i]}" 2>&1 | tail -40 >&2; echo "the directory does not start" >&2; exit 1; }
    sleep 1
  done
done
if [ -n "${KEEP:-}" ]; then env | grep '^PACKSTATION_TEST_'; echo "Enter stops the containers"; read -r _; exit; fi
# One after the other: the first makes the top entry of OpenLDAP, and all change the domain.
${GO:-go} test -count=1 -p 1 "$@" ./internal/directory/ ./internal/signin/ ./internal/cli/ -run 'ActiveDirectory|OpenLDAP'
