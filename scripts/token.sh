#!/usr/bin/env bash
# Prints an access token of a test user for the instance that `make dev` runs. WHO is ada, rob or uma.
set -euo pipefail
cd "$(dirname "$0")/.."

issuer=
[ ! -e dist/dev/running.env ] || . dist/dev/running.env
[ -n "$issuer" ] || { echo "run make dev first" >&2; exit 1; }
curl -fsS -u cli:cli-secret "$issuer/token" -d grant_type=password -d "username=${WHO:-ada}@example.org" -d password=password \
  --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
