#!/usr/bin/env bash
# Runs the sign-in test against a real identity provider, Dex, in a container.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=ghcr.io/dexidp/dex:v2.46.1

# The address is part of every token, so the port has to be known before Dex starts.
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
export PACKSTATION_TEST_OIDC_ISSUER="http://127.0.0.1:$port/dex"
config=$(mktemp)
id=
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null; rm -f "$config"' EXIT
sed "s#^issuer: .*#issuer: $PACKSTATION_TEST_OIDC_ISSUER#" scripts/dex.yaml >"$config"
# A person for the test of the browser. With the passwords in the file, Dex hangs when a token is refreshed, unless it
# uses PostgreSQL: https://github.com/dexidp/dex/issues/4209
echo 'connectors: [{type: mockCallback, id: mock, name: Mock}]' >>"$config"
chmod 644 "$config" # Dex runs as another user

id=$(podman run -d -p "127.0.0.1:$port:5556" --memory 256m -v "$config:/etc/dex/config.yaml:ro,z" "$SERVER" dex serve /etc/dex/config.yaml)
tries=0
until curl -fs -o /dev/null "$PACKSTATION_TEST_OIDC_ISSUER/.well-known/openid-configuration"; do
  [ $((tries += 1)) -le 60 ] || { podman logs "$id" >&2; echo "Dex does not start" >&2; exit 1; }
  sleep 0.5
done
${GO:-go} test -count=1 -run TestDex -v "$@" ./internal/auth/
