# shellcheck shell=bash disable=SC2154 # test-compose.sh and test-kube.sh run this and set the variables
# What both ways to deploy have in common. The caller has these functions:
#   container SERVICE   prints the ID or name of its container
#   sql QUERY           runs it in the database, and prints the result
fail() { echo "FAIL  $*" >&2; exit 1; }

# The rest of what the guide tells to prepare, in the directory with packstation.yaml. For the test: other ports, an
# identity provider for tokens, and no downloads of signatures.
prepare() { # issuer
  mkdir -m 700 secrets
  mkdir secrets/tls
  openssl rand -base64 32 >secrets/local-key
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout secrets/tls/tls.key -out secrets/tls/tls.crt \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
  chmod 644 secrets/local-key secrets/tls/*
  sed "s#^issuer: .*#issuer: $1#" "$root/scripts/dex.yaml" >dex.yaml
  port=$((20000 + $$ % 10000))
  sed -i "s/listen 443/listen $port/; s/listen \[::\]:443/listen [::]:$port/" ../nginx.conf
  chmod 755 "$dir" && chmod 644 dex.yaml
  cat >>packstation.yaml <<TEXT
  oidc:
    issuer: $1
    apiAudiences: [packstation]
    allowHttp: true
uploads:
  minFreeBytes: 0
TEXT
  export CURL_CA_BUNDLE=$PWD/secrets/tls/tls.crt SSL_CERT_FILE=$PWD/secrets/tls/tls.crt
  url=https://localhost:$port
}

# The signatures in the image are as old as the image.
allow_old_signatures() {
  sql "INSERT INTO policy_versions (version, document) SELECT version + 1, regexp_replace(document, 'maxSignatureAge: [0-9]+h', 'maxSignatureAge: 87600h') FROM policy_versions"
}

answers() {
  local tries=0
  until curl -fs --fail-early "$url/readyz" "$dex/.well-known/openid-configuration" >/dev/null; do
    [ $((tries += 1)) -le 60 ] || fail "the main instance is not ready"
    sleep 0.5
  done
}
ready() {
  answers
  # If it cannot open its socket, it is started again, and then it can work by luck.
  [ "$("$ENGINE" inspect "$(container main)" --format '{{.RestartCount}}')" = 0 ] || fail "main needed another start: $("$ENGINE" logs "$(container main)" 2>&1 | grep 'error:')"
}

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

# Each client has its own address, and not the one that it claims.
check_addresses() {
  local ip found
  for ip in 127.0.0.1 127.0.0.2; do
    curl -s -o /dev/null --interface "$ip" --resolve "localhost:$port:127.0.0.1" -H 'X-Forwarded-For: 6.6.6.6' -H "Authorization: Bearer $(token uma)" "$url/api/v1/components"
  done
  found=$(sql "SELECT string_agg(host(source_ip::inet), ' ' ORDER BY seq) FROM audit_events WHERE action = 'component.list'") # refused
  [ "$found" = "127.0.0.1 127.0.0.2" ] || fail "the clients have the addresses $found"
  echo "ok    the addresses of the clients arrive"
}

check_locked() { # service. $join is the token that must not be in a variable.
  "$ENGINE" inspect "$(container "$1")" | S=$1 JOIN=$join python3 -c '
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
  echo "ok    $1 is locked"
}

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
