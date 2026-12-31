#!/usr/bin/env bash
# Prepares an installation with Compose or podman kube play. It creates the directory site next to deploy, with your settings and
# secrets, and sets up the database, the user "admin" and the first worker. It starts neither Packstation nor the worker.
# See docs/compose.md.
set -euo pipefail

usage() {
  cat <<'TEXT'
usage: deploy/install.sh --host NAME --certificate FILE --key FILE --image IMAGE [--kube-play] [--no-worker]

  --host         host name of Packstation, for example packstation.example.org
  --certificate  certificate of this host name, followed by the intermediate certificates
  --key          private key of the certificate
  --image        image of Packstation, for example ghcr.io/packstation/packstation:0.1.0
  --kube-play    for podman kube play instead of Compose
  --no-worker    without a worker on this host
TEXT
}
fail() { echo "install.sh: $*" >&2; exit 1; }

host='' certificate='' key='' image='' kube='' worker=scanner-1
while [ $# -gt 0 ]; do
  case $1 in
    --host | --certificate | --key | --image)
      [ $# -ge 2 ] || fail "$1 needs a value"
      declare "${1#--}=$2"
      shift ;;
    --kube-play) kube=1 ;;
    --no-worker) worker= ;;
    -h | --help) usage; exit ;;
    *) usage >&2; fail "unknown option $1" ;;
  esac
  shift
done
[ -n "$host" ] && [ -n "$certificate" ] && [ -n "$key" ] && [ -n "$image" ] || { usage >&2; exit 2; }
[[ $host =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || fail "--host is only the name, without https:// and without a port"
host=${host,,} # browsers send it like this
[[ $image =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]] || fail "--image is not the name of an image"
for file in "$certificate" "$key"; do
  [ -f "$file" ] && [ -r "$file" ] || fail "cannot read $file"
done
certificate=$(realpath "$certificate") key=$(realpath "$key")
if command -v openssl >/dev/null; then
  [ "$(openssl x509 -in "$certificate" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$key" -pubout -passin pass: 2>/dev/null || echo none)" ] ||
    fail "$key is not the private key of $certificate, or it has a password"
fi

cd "$(dirname "$0")/.."
root=$PWD
[ ! -e site ] && [ ! -L site ] || fail "$root/site exists already, nothing was changed"
[ -z "$(find deploy ! -perm -o=r -print -quit -o -type d ! -perm -o=x -print -quit)" ] ||
  fail "the containers cannot read all files in deploy. Run this first: chmod -R a+rX deploy"
umask 022
mkdir site # if two start at the same time, only one can do this

# If a step fails, the containers and site are removed again, and the next attempt starts from the beginning. The volumes stay.
step='copying the settings' down=()
ended() {
  [ -n "$step" ] || return 0
  trap '' INT TERM HUP
  [ ${#down[@]} = 0 ] || "${down[@]}" >/dev/null 2>&1 || echo "install.sh: cannot remove the containers" >&2
  rm -rf "${root:?}/site"
  echo "install.sh: failed while $step. Correct the cause and run the same command again." >&2
  [ ${#down[@]} = 0 ] || echo 'If the error above says that there already is an admin, see "The database already has an admin" in docs/compose.md.' >&2
}
trap ended EXIT
trap 'exit 1' INT TERM HUP

# Your settings. The users in the containers must be able to read the files, so only the directory protects the secrets.
cp -r deploy/example/. site
chmod 700 site/secrets
cd site
install -m 644 "$certificate" secrets/tls/tls.crt
install -m 644 "$key" secrets/tls/tls.key
sed -i "s|^PACKSTATION_IMAGE=.*|PACKSTATION_IMAGE=$image|" .env
sed -i "s|packstation.example.org|$host|" packstation.yaml
[ -n "$worker" ] || sed -i 's|^COMPOSE_FILE=.*|COMPOSE_FILE=../deploy/compose/compose.central.yaml:compose.yaml|' .env

# An installation in another directory has the same names. The next step would replace its containers.
step='looking for containers of Packstation'
if [ -n "$kube" ]; then
  parts='nginx|central|migrate|run|database|worker|gate|clamav|signatures|scanner|scanner-worker'
  found=$(podman pod ps --format '{{.Name}}')
  found=$(grep -xE "${PACKSTATION_NAME:-packstation}-($parts)" <<<"$found" || true)
else
  found=$(docker compose ps -a -q)
fi
[ -z "$found" ] || { step=; rm -rf "${root:?}/site"; fail "this host already has containers of Packstation, nothing was changed"; }

# The database, the first admin and the first worker.
step='setting up the database'
if [ -n "$kube" ]; then
  packstation=(../deploy/kube/play.sh run) down=(../deploy/kube/play.sh down)
else
  packstation=(docker compose run --rm -T central) down=(docker compose down)
fi
output=$("${packstation[@]}" init --admin-user admin ${worker:+--worker "$worker"} </dev/null)
step=

echo "Packstation is set up. Your settings are in $PWD."
grep '^setup code' <<<"$output"
[ -z "$worker" ] || sed -n 's/^join token: //p' <<<"$output" >secrets/worker/join-token ||
  fail 'the join token of the worker is not saved. Create a new one in Administration > Workers, and save it in site/secrets/worker/join-token.'
