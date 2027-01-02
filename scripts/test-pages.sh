#!/usr/bin/env bash
# Opens every page of the web interface in Chrome and checks it with axe-core. Uses the instance of make dev, on a free
# port. CHROME is the browser, if it is not found by itself.
set -euo pipefail
cd "$(dirname "$0")/.."

AXE=4.14.1
AXE_SHA256=e6b0ce02b84d892e2e33e403485e7f3d6c29e2be6df65daf44d89ba564139745
dir=$PWD/dist/test-pages
axe=$dir/axe-core-$AXE.tgz

[ -n "${CHROME:-}" ] || CHROME=$(command -v google-chrome || command -v chromium || command -v chromium-browser) || {
  echo "Chrome is missing. Set CHROME to its path." >&2
  exit 1
}
rm -rf "$dir/profile"
mkdir -p "$dir/profile"
[ -s "$axe" ] || curl -fsSL --retry 3 -o "$axe" "https://registry.npmjs.org/axe-core/-/axe-core-$AXE.tgz"
echo "$AXE_SHA256  $axe" | sha256sum --check --quiet || { rm -f "$axe"; exit 1; }
tar -xzf "$axe" -C "$dir" package/axe.min.js

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
PORT=$port scripts/dev.sh >"$dir/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null && wait "$server" || true' EXIT
url=https://localhost:$port
get() { curl -fs --cacert dist/dev/tls.crt "$@"; }
tries=0
# On a busy computer, each podman command of dev.sh can take ten seconds. If a container does not start, dev.sh ends itself.
until [ -s dist/dev/tls.crt ] && get -o /dev/null "$url/readyz"; do # dev.sh makes the certificate at its first start
  kill -0 "$server" 2>/dev/null && [ $((tries += 1)) -le 600 ] || { cat "$dir/server.log" >&2; echo "Packstation does not start" >&2; exit 1; }
  sleep 0.5
done

# The first request of a user creates the user, and the files belong to one.
for who in ada rob uma; do
  get -o /dev/null -H "Authorization: Bearer $(WHO=$who scripts/token.sh)" "$url/api/v1/me"
done
podman exec -i packstation-dev-db psql -q -v ON_ERROR_STOP=1 -U postgres packstation <test/pages/data.sql

sql="podman exec packstation-dev-db psql -q -v ON_ERROR_STOP=1 -U postgres packstation -c"
RESTORE="$sql 'UPDATE instance SET restored_at = now(), finished_at = NULL; UPDATE releases SET status = \$\$paused\$\$ WHERE status = \$\$active\$\$'" CHROME=$CHROME PROFILE=$dir/profile URL=$url AXE=$dir/package/axe.min.js node test/pages/check.mjs
