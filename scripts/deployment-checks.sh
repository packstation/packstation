# shellcheck shell=bash disable=SC2154 # test-compose.sh and test-kube.sh run this and set the variables
# What both ways to deploy have in common. The caller has these functions:
#   container SERVICE   prints the ID or name of its container
#   sql QUERY           runs it in the database, and prints the result
#   inside SERVICE COMMAND...   runs a command of the ClamAV image in the network of a service. Other images have no nc.
fail() { echo "FAIL  $*" >&2; exit 1; }

compile_scan() { # while the containers start. Without a build cache it takes half a minute.
  (cd "$root" && exec ${GO:-go} test -c -o "$dir/e2e.test" ./test/e2e) &
  compiling=$!
}

# What the guide tells to prepare, next to the directory deploy. Goes to the new directory site. For the test: other ports, and
# an identity provider for tokens.
prepare() { # issuer
  cp -r deploy/example site
  cd site
  chmod 700 secrets
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout secrets/tls/tls.key -out secrets/tls/tls.crt \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
  chmod 644 secrets/tls/*
  sed "s#^issuer: .*#issuer: $1#" "$root/scripts/dex.yaml" >dex.yaml
  port=$((20000 + $$ % 10000))
  sed "s/listen 443/listen $port/; s/listen \[::\]:443/listen [::]:$port/" ../deploy/nginx.conf >nginx.conf
  chmod 755 "$dir" && chmod 644 dex.yaml nginx.conf
  cat >>packstation.yaml <<TEXT
  oidc:
    issuer: $1
    apiAudiences: [packstation]
    allowHttp: true
uploads:
  minFreeBytes: 0
TEXT
  own_scanner_clamav
  export CURL_CA_BUNDLE=$PWD/secrets/tls/tls.crt SSL_CERT_FILE=$PWD/secrets/tls/tls.crt
  url=https://localhost:$port
}

# install.sh as in the guide, in a directory of its own. The caller sets the names of the containers, and starts them afterwards.
installs() { # options
  mkdir "$dir/install"
  cp -r "$root/deploy" "$dir/install/deploy"
  cd "$dir/install"
  local try=(deploy/install.sh --host Packstation.test --certificate "$dir/site/secrets/tls/tls.crt" --key "$dir/site/secrets/tls/tls.key" "$@")
  chmod o-r deploy/compose/postgres/pg_hba.conf
  ! "${try[@]}" --image "$IMAGE" >out 2>&1 || fail "install.sh goes on with files that the containers cannot read"
  grep -q "chmod -R a+rX deploy" out && [ ! -e site ] || fail "install.sh does not say how to make the files readable: $(cat out)"
  chmod o+r deploy/compose/postgres/pg_hba.conf
  ! "${try[@]}" --image localhost/packstation:none >out 2>&1 || fail "install.sh accepts an image that does not exist"
  grep -q 'run the same command again' out || fail "install.sh does not say how to go on: $(cat out)"
  [ ! -e site ] || fail "install.sh leaves a part of site after an error"
  "${try[@]}" --image "$IMAGE" >out || fail "install.sh: $(cat out)"
  [ "$(grep -c '^setup code: ' out)" = 1 ] || fail "install.sh shows no setup code"
  ! grep -q pkj_ out || fail "install.sh shows the join token"
  ! grep -rqF "$(sed -n 's/^setup code: //p' out)" site || fail "install.sh saves the setup code"
  grep -q '^pkj_' site/secrets/worker/join-token || fail "install.sh saves no join token"
  [ "$(stat -c %a site site/secrets site/secrets/tls/tls.key site/secrets/worker/join-token | paste -sd' ')" = '755 700 644 644' ] || fail "the permissions of site are wrong"
  cmp site/secrets/tls/tls.key "$dir/site/secrets/tls/tls.key"
  grep -q 'publicUrl: https://packstation.test$' site/packstation.yaml || fail "install.sh does not set the host name"
  find site -type f -exec sha256sum {} + | sort >before
  ! "${try[@]}" --image "$IMAGE" >out 2>&1 || fail "install.sh runs a second time"
  find site -type f -exec sha256sum {} + | sort | cmp - before || fail "a second install.sh changes site"

  # From another directory, with the same names: not next to the containers, and not into the database that they leave.
  mkdir "$dir/install-again"
  cp -r deploy "$dir/install-again/deploy"
  try[0]=$dir/install-again/deploy/install.sh
  ! "${try[@]}" --image "$IMAGE" >out 2>&1 || fail "install.sh sets up a second installation on the same host"
  grep -q 'already has containers' out || fail "install.sh does not say that Packstation is there: $(cat out)"
  case " $* " in
    *' --kube-play '*) deploy/kube/play.sh down ;;
    *) (cd site && docker compose down) ;;
  esac
  ! "${try[@]}" --image "$IMAGE" >out 2>&1 || fail "install.sh uses a database that has an admin"
  grep -q 'The database already has an admin' out || fail "install.sh does not say what to do with the old database: $(cat out)"
  [ ! -e "$dir/install-again/site" ] || fail "install.sh leaves a site that does not work"
  cd site
}

setting() { # name, value. Changes it in the file .env.
  sed -i "/^$1=/d" .env
  echo "$1=$2" >>.env
}
# From make with SCANNER_CLAMAV_DIR. It goes to .env, because Compose and play.sh would prefer a variable of the shell to a later change there.
scanner_clamav=${SCANNER_CLAMAV_IMAGE:-}
unset SCANNER_CLAMAV_IMAGE
own_scanner_clamav() { [ -z "$scanner_clamav" ] || setting SCANNER_CLAMAV_IMAGE "$scanner_clamav"; }
parts() { # central, worker or both: what Compose starts here
  local files=
  for part; do files+=../deploy/compose/compose.$part.yaml:; done
  setting COMPOSE_FILE "${files}compose.yaml"
}
no_downloads() { # a command for the signatures of the image. Prints a part for the file compose.yaml.
  cat >signatures.sh <<TEXT
#!/bin/sh
$1
cp /scanner/current/packstation.* /var/lib/clamav/
date '+ClamAV-VDB:%d %b %Y' >/var/lib/clamav/daily.ctd # clamav.sh waits for signatures of today
trap 'exit 0' TERM
sleep infinity & wait
TEXT
  chmod 644 signatures.sh
  mkdir -p kube
  sed 's#/scanner/current/signatures.sh#/signatures.sh#
    s#^      volumeMounts:$#&\n        - {name: test, mountPath: "/signatures.sh:ro,z"}#
    s#^  volumes:$#&\n    - {name: test, hostPath: {path: ../../site/signatures.sh, type: File}}#' ../deploy/kube/signatures.yaml >kube/signatures.yaml
  [ "$(grep -c '/signatures.sh' kube/signatures.yaml)" = 3 ] || fail "signatures.yaml still downloads"
  echo '  signatures: {entrypoint: [sh, /signatures.sh], volumes: ["../../site/signatures.sh:/signatures.sh:ro,z"]}'
}
only_new='rm -f /var/lib/clamav/main*' # they take a third of the memory

# The signatures in the image are as old as the image.
allow_old_signatures() {
  [ "$(sql "INSERT INTO policy_versions (version, document) SELECT version + 1, regexp_replace(document, 'maxSignatureAge: [0-9]+d', 'maxSignatureAge: any') FROM policy_versions WHERE document ~ 'maxSignatureAge: [0-9]+d'")" = "INSERT 0 1" ] ||
    fail "the policy does not say how old the signatures of clamav may be"
}

open_on() { # port; prints the addresses of the host where it is open
  local a
  for a in 127.0.0.1 $(hostname -I); do ! timeout 2 bash -c "</dev/tcp/$a/$1" 2>/dev/null || echo "$a"; done | paste -sd' '
}

slow_upload() { # command that stops the server. The upload needs longer than the 10 seconds that a container has by default.
  local id upload
  head -c 32000000 /dev/zero >"$dir/slow"
  id=$(curl -fsS -H "Authorization: Bearer $(token uma)" -H 'Content-Type: application/json' "$url/api/v1/submissions" -d '{"filename": "slow"}' |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
  curl -sS --limit-rate 1600k -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: Bearer $(token uma)" -H 'Content-Type: application/octet-stream' \
    -T "$dir/slow" "$url/api/v1/submissions/$id/content" >"$dir/code" 2>"$dir/slow.err" & upload=$!
  sleep 2
  "$@"
  wait "$upload" || true
  [ "$(cat "$dir/code")" = 200 ] || fail "an upload during \"$*\" ends with $(cat "$dir/code" "$dir/slow.err")"
}

answers() {
  local tries=0
  until curl -fs --fail-early "$url/readyz" "$dex/.well-known/openid-configuration" >/dev/null; do
    [ $((tries += 1)) -le 60 ] || fail "Central Packstation is not ready"
    sleep 0.5
  done
}
ready() {
  answers
  # If it cannot open its socket, it is started again, and then it can work by luck.
  [ "$("$ENGINE" inspect "$(container central)" --format '{{.RestartCount}}')" = 0 ] || fail "central needed another start: $("$ENGINE" logs "$(container central)" 2>&1 | grep 'error:')"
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
  [ -z "$compiling" ] || wait "$compiling" || fail "the test of the scans does not compile"
  compiling=
  (cd "$root/test/e2e" && PACKSTATION_E2E_URL=$url PACKSTATION_E2E_TOKEN=$(token uma) "$dir/e2e.test" -test.count=1 -test.v -test.timeout=10m -test.run "TestScan${1:+/^$1\$}")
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
if s in ("central", "worker", "gate") and any("BEGIN" in e or os.environ["JOIN"] in e for e in c["Config"]["Env"]): problems.append("has a secret in a variable")
if s == "gate" and c["Mounts"]: problems.append("has files")
sys.exit(f"{s} " + ", ".join(problems) if problems else 0)' || fail "see above"
  echo "ok    $1 is locked"
}

reached() { # service, then host:port of all targets; prints those that answer
  # shellcheck disable=SC2016 # the shell in the container has the variables
  inside "$1" sh -c 'for t; do (nc -z -w 3 "${t%:*}" "${t##*:}" 2>/dev/null && echo "$t") & done; wait' sh "${@:2}" | sort | paste -sd' ' -
}

gate_buffers() { # the sizes from the deployment files, or slow clients can fill the memory of the gate
  local found; found=$(inside gate cat /proc/sys/net/ipv4/tcp_rmem /proc/sys/net/ipv4/tcp_wmem | tr '\t\n' '  ')
  [ "$found" = "4096 131072 2097152 4096 16384 1048576 " ] || fail "the network buffers of the gate have the sizes $found"
}

nginx_memory() { # the network buffers of running downloads count for it
  local found; found=$("$ENGINE" inspect "$(container nginx)" --format '{{.HostConfig.Memory}}')
  [ "$found" -ge $((1 << 30)) ] || fail "nginx has a limit of $((found >> 20)) MB of memory, but the buffers of 200 downloads need up to 800 MB"
}

scan_time() { # CLAMAV_MAX_SCAN_TIME from the file .env, in the settings that ClamAV runs with
  local found; found=$("$ENGINE" exec "$(container clamav)" grep ^MaxScanTime /var/log/clamav/clamd.conf)
  [ "$found" = "MaxScanTime 1300000" ] || fail "ClamAV has the time limit $found"
  echo "ok    the time limit of ClamAV can be changed"
}

# When both sides send and do not read, the buffers of the gate are full in both directions, and they count for its memory.
# This starts another gate with the limits of the real one, because Central Packstation does not send enough.
slow_clients() (
  net=$name-slow
  # shellcheck disable=SC2329 # the trap calls it
  end() { "$ENGINE" rm -f "$net-central" "$net-gate" && "$ENGINE" network rm "$net"; }
  trap 'end >/dev/null 2>&1 || true' EXIT
  read -r memory image < <("$ENGINE" inspect "$(container gate)" --format '{{.HostConfig.Memory}} {{.Config.Image}}')
  options=()
  for buffer in tcp_rmem tcp_wmem; do
    options+=(--sysctl "net.ipv4.$buffer=$(inside gate cat "/proc/sys/net/ipv4/$buffer" | tr '\t' ' ')")
  done
  "$ENGINE" network create --internal "$net" >/dev/null
  "$ENGINE" run -d --name "$net-central" --memory 256m --network "$net" --network-alias central --entrypoint nc "$clamav_image" -lk -p 9443 -e cat /dev/zero >/dev/null
  "$ENGINE" run -d --name "$net-gate" --network "$net" --network-alias gate --memory "$memory" --memory-swap "$memory" "${options[@]}" \
    -e PACKSTATION_CENTRAL_URL=https://central:9443 "$image" gate >/dev/null
  sleep 1
  # All at once, which needs the most memory. nc as central drops some of them, so a client connects again until all are open, also at the end.
  # shellcheck disable=SC2016 # the shell in the container has the variables
  open=$("$ENGINE" run --rm --memory 256m --network "$net" --entrypoint sh "$clamav_image" -c '
    open() { netstat -tn | grep -c ":9443 *ESTABLISHED"; }
    i=0; while [ $i -lt 64 ]; do while :; do nc gate 9443 -e cat /dev/zero 2>/dev/null; sleep 1; done & i=$((i + 1)); done
    all() { i=0; while [ $i -lt 20 ] && [ "$(open)" -lt 64 ]; do sleep 1; i=$((i + 1)); done; }
    all; sleep 5; all; open') || true # without an open connection, grep fails
  state=$("$ENGINE" inspect "$net-gate" --format '{{.State.Running}} {{.State.ExitCode}}')
  [ "$state $open" = "true 0 64" ] || fail "slow clients stop a gate with $((memory >> 20)) MB and ${options[*]}: running $state, $open connections"
  echo "ok    clients that do not read cannot stop the gate"
)

outside_names() { # the networks of ClamAV and of the worker
  local gateway network service
  inside signatures nslookup database.clamav.net >/dev/null 2>&1 || fail "the updates cannot look up the servers with the signatures"
  for service in clamav worker; do
    ! inside "$service" nslookup database.clamav.net >/dev/null 2>&1 || fail "$service can look up names of the internet"
    # Podman has a name server at the gateway, which also answers a program that does not read resolv.conf.
    for network; do
      gateway=$("$ENGINE" network inspect "$network" | sed -n 's/.*"gateway": "\([0-9.]*\)".*/\1/Ip' | head -1)
      [ -n "$gateway" ] || fail "the network $network has no gateway"
      ! inside "$service" nslookup database.clamav.net "$gateway" >/dev/null 2>&1 || fail "$service can look up names of the internet at $gateway"
    done
  done
  echo "ok    ClamAV and the worker cannot look up names of the internet"
}
