#!/usr/bin/env bash
# Shows api/openapi.yaml in Swagger UI, with a mock server behind "Try it out". For development only.
# Both listen on this machine only. DOCS_PORT and MOCK_PORT change the ports.
set -euo pipefail

SWAGGER_UI=docker.io/swaggerapi/swagger-ui:v5.36.0
PRISM=docker.io/stoplight/prism:5.14.2 # 5.15.8 to 5.15.10 crash on start
docs_port=${DOCS_PORT:-8081}
mock_port=${MOCK_PORT:-4010}

cd "$(dirname "$0")/.."
dir=$(mktemp -d)
ids=()
cleanup() {
  [ ${#ids[@]} -eq 0 ] || podman rm -f -t 1 "${ids[@]}" >/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 0' INT TERM

# The page sends its requests to the first server of the contract, so point that at the mock server.
sed "s#^  - url: /\$#  - url: http://127.0.0.1:$mock_port#" api/openapi.yaml >"$dir/openapi.yaml"
grep -q "http://127.0.0.1:$mock_port" "$dir/openapi.yaml" || { echo "api/openapi.yaml: server entry not found" >&2; exit 1; }
chmod 755 "$dir"

ids+=("$(podman run -d --memory 512m -p "127.0.0.1:$mock_port:4010" -v "$dir:/api:ro,z" "$PRISM" mock -h 0.0.0.0 /api/openapi.yaml)")
ids+=("$(podman run -d --memory 256m -p "127.0.0.1:$docs_port:8080" -v "$dir:/api:ro,z" \
  -e SWAGGER_JSON=/api/openapi.yaml -e PERSIST_AUTHORIZATION=true "$SWAGGER_UI")")

for url in "http://127.0.0.1:$mock_port/healthz" "http://127.0.0.1:$docs_port/openapi.yaml"; do
  tries=0
  until curl -fs -m 1 -o /dev/null "$url"; do
    if [ $((tries += 1)) -gt 40 ]; then
      for id in "${ids[@]}"; do podman logs --tail 15 "$id" >&2; done
      echo "$url does not answer" >&2
      exit 1
    fi
    sleep 0.5
  done
done

echo "API:  http://127.0.0.1:$docs_port   (Authorize: any text works as the token)"
echo "Mock: http://127.0.0.1:$mock_port"
echo "Press Ctrl+C to stop. Restart after a change to api/openapi.yaml."
podman wait "${ids[@]}" >/dev/null &
wait $!
