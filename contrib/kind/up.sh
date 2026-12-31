#!/usr/bin/env bash
# Starts Packstation with all its parts in a kind cluster, for tests only. See README.md.
. "$(dirname "$0")/lib.sh"
repo=$(cd "$here/../.." && pwd)
PORT=${PORT:-8543} KEYCLOAK_PORT=${KEYCLOAK_PORT:-8544}
APP=https://packstation.localhost:$PORT SSO=https://keycloak.localhost:$KEYCLOAK_PORT
CHARTS_REF=bf8b283c1a1f1634e04c0443cc5ea6d9ca334053
NODE_IMAGE=docker.io/kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5

need kind kubectl helm openssl curl "$ENGINE"
"$ENGINE" info >/dev/null 2>&1 || die "$ENGINE does not answer"
umask 077
mkdir -p "$state"
echo "$ENGINE" >"$state/engine"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

if [ -n "${CHARTS:-}" ]; then charts=$(cd "$CHARTS" && pwd); else
  charts=$state/charts
  need git
  [ -d "$charts/.git" ] || git clone -q https://github.com/packstation/charts "$charts"
  git -C "$charts" checkout -q "$CHARTS_REF" 2>/dev/null || { git -C "$charts" fetch -q origin && git -C "$charts" checkout -q "$CHARTS_REF"; }
fi

say "image"
if [ -n "${IMAGE:-}" ]; then
  image=$IMAGE
else
  [ -f "$repo/Containerfile" ] || die "no Containerfile in $repo"
  limits=; [ "$ENGINE" != podman ] || limits="--memory 3g --memory-swap 3g"
  # kind cannot always load an image with attestations.
  # shellcheck disable=SC2086
  BUILDX_NO_DEFAULT_ATTESTATIONS=1 "$ENGINE" build $limits --build-arg VERSION=kind -t localhost/packstation:kind -f "$repo/Containerfile" "$repo" || die "the build failed"
  # A tag for each build, so that Kubernetes starts the new one.
  id=$("$ENGINE" image inspect localhost/packstation:kind --format '{{.Id}}'); id=${id#sha256:}
  image=localhost/packstation:kind-${id:0:12}
  "$ENGINE" tag localhost/packstation:kind "$image"
  echo "$image" >>"$state/images"
fi
scanner_clamav=$("$repo/scripts/image.sh" scanner-clamav) # for the worker
scanner_tag=${scanner_clamav%@*} scanner_digest=
[ "$scanner_tag" = "$scanner_clamav" ] || scanner_digest=${scanner_clamav#*@}

say "cluster"
if exists; then
  [ "$(cat "$state/ports" 2>/dev/null)" = "$PORT $KEYCLOAK_PORT" ] || die "the cluster $CLUSTER exists with other ports or without $state, run down.sh first"
  "$ENGINE" start "$NODE" >/dev/null
else
  rm -rf "$state/secrets" "$state/sign-in.txt" "$state/setup-code" "$state/samples" "$state"/sample-*
  cat >"$tmp/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraPortMappings:
      - {containerPort: 30443, hostPort: $PORT, listenAddress: 127.0.0.1}
      - {containerPort: 30444, hostPort: $KEYCLOAK_PORT, listenAddress: 127.0.0.1}
YAML
  kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --config "$tmp/kind.yaml" --wait 180s || die "kind could not create the cluster"
  echo "$PORT $KEYCLOAK_PORT" >"$state/ports"
fi
limit_node
kind export kubeconfig --name "$CLUSTER" >/dev/null 2>&1
for i in $(seq 90); do kubectl get --raw /readyz >/dev/null 2>&1 && break; sleep 2; done

# The node pulls all images that are not on this computer.
for local in "$image" "$scanner_clamav"; do
  [ "$local" = "${local%@*}" ] || continue # with a digest, the node only takes it from its registry
  "$ENGINE" image inspect "$local" >/dev/null 2>&1 || continue
  "$ENGINE" save "$local" -o "$tmp/image.tar"
  kind load image-archive "$tmp/image.tar" --name "$CLUSTER" || die "kind could not load $local"
  rm "$tmp/image.tar"
done

say "passwords and certificates"
secrets=$state/secrets
random() { openssl rand -hex "$1" | tr -d '\n'; }
certificate() { # name, host
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 -subj "/CN=$2" -CA "$secrets/ca.crt" -CAkey "$secrets/ca.key" \
    -addext "subjectAltName=DNS:$2" -addext basicConstraints=CA:FALSE -addext extendedKeyUsage=serverAuth -keyout "$secrets/$1.key" -out "$secrets/$1.crt" 2>/dev/null
}
if [ ! -f "$secrets/complete" ]; then
  rm -rf "$secrets"; mkdir -p "$secrets"
  for name in database-owner database-password client-default client-northwind s3-access s3-secret keycloak-admin; do random 20 >"$secrets/$name"; done
  for name in anna uwe rita carl pat; do random 10 >"$secrets/user-$name"; done
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 -subj "/CN=Packstation test CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$secrets/ca.key" -out "$secrets/ca.crt" 2>/dev/null
  certificate packstation packstation.localhost
  certificate keycloak keycloak.localhost
  certificate s3 s3.s3.svc
  touch "$secrets/complete"
fi
for realm in example-corp northwind; do
  text=$(cat "$here/realms/$realm.json")
  text=${text//@APP@/$APP}
  for name in client-default client-northwind user-anna user-uwe user-rita user-carl user-pat; do
    text=${text//@$name@/$(cat "$secrets/$name")}
  done
  printf '%s\n' "$text" >"$secrets/$realm-realm.json"
done

apply() { kubectl "$@" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }
for n in packstation packstation-worker keycloak s3; do apply create namespace "$n"; done
owner=$(cat "$secrets/database-owner") password=$(cat "$secrets/database-password")
printf 'postgres://packstation_owner:%s@postgres/packstation?sslmode=disable' "$owner" >"$secrets/migration-url"
printf 'postgres://packstation:%s@postgres/packstation?sslmode=disable' "$password" >"$secrets/url"
apply -n packstation create secret generic packstation-database --from-file=owner-password="$secrets/database-owner" \
  --from-file=password="$secrets/database-password" --from-file=migration-url="$secrets/migration-url" --from-file=url="$secrets/url"
apply -n packstation create secret generic packstation-oidc --from-file=client-secret="$secrets/client-default"
apply -n packstation create secret generic packstation-northwind --from-file=client-secret="$secrets/client-northwind"
apply -n packstation create secret generic packstation-s3 --from-file=access-key="$secrets/s3-access" --from-file=secret-key="$secrets/s3-secret"
apply -n packstation create secret tls packstation-tls --cert="$secrets/packstation.crt" --key="$secrets/packstation.key"
apply -n packstation create configmap test-ca --from-file=ca.crt="$secrets/ca.crt"
apply -n keycloak create secret tls keycloak-tls --cert="$secrets/keycloak.crt" --key="$secrets/keycloak.key"
apply -n keycloak create secret generic keycloak-realms --from-file="$secrets/example-corp-realm.json" --from-file="$secrets/northwind-realm.json"
apply -n keycloak create secret generic keycloak-admin --from-file=password="$secrets/keycloak-admin"
apply -n s3 create secret tls s3-tls --cert="$secrets/s3.crt" --key="$secrets/s3.key"
apply -n s3 create secret generic s3-root --from-file=access-key="$secrets/s3-access" --from-file=secret-key="$secrets/s3-secret"

render() { sed -e "s|@PORT@|$PORT|g" -e "s|@KEYCLOAK_PORT@|$KEYCLOAK_PORT|g" "$here/$1"; }
# Pods find Keycloak by the same name as the browser.
kubectl -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}' >"$tmp/Corefile"
if ! grep -q keycloak.localhost "$tmp/Corefile"; then
  awk '/kubernetes cluster.local/ { print "    rewrite name exact keycloak.localhost keycloak.keycloak.svc.cluster.local" } { print }' "$tmp/Corefile" >"$tmp/Corefile.new"
  kubectl -n kube-system create configmap coredns --from-file=Corefile="$tmp/Corefile.new" --dry-run=client -o yaml | kubectl replace -f - >/dev/null
  kubectl -n kube-system rollout restart deployment/coredns >/dev/null
fi

say "PostgreSQL, Keycloak and S3"
rollout() { kubectl -n "$1" rollout status "deployment/$2" --timeout 10m || { kubectl -n "$1" get pods; die "$2 is not ready"; }; }
kubectl apply -f "$here/manifests/base.yaml" >/dev/null
# The database of the charts, with less memory.
sed 's/requests: {cpu: 100m, memory: 256Mi}, limits: {memory: 1Gi}/requests: {cpu: 50m, memory: 96Mi}, limits: {memory: 256Mi}/' \
  "$charts/examples/postgres.yaml" | kubectl -n packstation apply -f - >/dev/null
render manifests/keycloak.yaml | kubectl apply -f - >/dev/null
kubectl apply -f "$here/manifests/s3.yaml" >/dev/null
rollout packstation postgres
rollout s3 s3
rollout keycloak keycloak

say "Packstation"
render values-central.yaml >"$tmp/central.yaml"
helm upgrade --install packstation "$charts/charts/packstation" -n packstation -f "$tmp/central.yaml" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" >/dev/null || die "helm could not install Packstation"
rollout packstation packstation
in_packstation() { kubectl -n packstation exec deployment/packstation -c packstation -- packstation "$@"; }
if [ ! -f "$state/setup-code" ]; then
  out=$(in_packstation init --admin-user ada) || die "packstation init failed"
  printf '%s\n' "$out" | sed -n 's/^setup code: //p' >"$state/setup-code"
fi
in_packstation grant --role admin --group /packstation-admins >/dev/null
in_packstation grant --role submitter --group /uploaders >/dev/null
in_packstation grant --role releaser --group /releasers >/dev/null
in_packstation grant --role submitter --group northwind:/staff >/dev/null

# Requests like those of a browser, with the certificates of this cluster.
web() { curl -sS --fail-with-body --max-time 60 --cacert "$secrets/ca.crt" \
  --resolve "packstation.localhost:$PORT:127.0.0.1" --resolve "keycloak.localhost:$KEYCLOAK_PORT:127.0.0.1" "$@"; }
api() { # person, method, path, curl options
  local out
  out=$(web -b "$tmp/$1" -c "$tmp/$1" -H "Origin: $APP" -X "$2" "$APP/api/v1/$3" "${@:4}") || { echo "$2 $3: $out" >&2; return 1; }
  printf '%s' "$out"
}
json() { api "$1" "$2" "$3" -H 'Content-Type: application/json' -d "$4"; }
field() { grep -o "\"$1\": *\"[^\"]*\"" | head -1 | cut -d'"' -f4; }
sign_in() { # person of example-corp: the sign-in of the browser, through Keycloak
  local action
  action=$(web -L -b "$tmp/$1" -c "$tmp/$1" "$APP/sign-in?provider=default" | tr '\n' ' ' |
    grep -o '<form[^>]*id="kc-form-login"[^>]*>' | grep -o 'action="[^"]*"' | cut -d'"' -f2)
  [ -n "$action" ] || die "no sign-in page of Keycloak for $1"
  web -L -b "$tmp/$1" -c "$tmp/$1" -o /dev/null --data-urlencode "username=$1" --data-urlencode "password@$secrets/user-$1" "${action//&amp;/&}"
  api "$1" GET me >/dev/null || die "$1 could not sign in"
}

# A pod that is ready can take a moment to get requests from outside.
for url in "$APP/readyz" "$SSO/realms/northwind"; do
  for i in $(seq 30); do
    ! web -o /dev/null "$url" 2>/dev/null || break
    [ "$i" != 30 ] || die "$url does not answer"
    sleep 2
  done
done

say "worker"
if ! kubectl -n packstation-worker get secret packstation-join-token >/dev/null 2>&1; then
  sign_in anna
  id=$(api anna GET components | tr '{' '\n' | grep '"worker-1"' | field id || true)
  if [ -n "$id" ]; then token=$(api anna POST "components/$id/join-token" | field value)
  else token=$(json anna POST components '{"kind": "worker", "name": "worker-1", "scanners": ["clamav"]}' | field value); fi
  [ -n "$token" ] || die "no join token"
  printf '%s' "$token" >"$secrets/join-token"
  apply -n packstation-worker create secret generic packstation-join-token --from-file=join-token="$secrets/join-token"
fi
helm upgrade --install packstation-worker "$charts/charts/packstation-worker" -n packstation-worker -f "$here/values-worker.yaml" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --set clamav.scannerImage.repository="${scanner_tag%:*}" --set-string clamav.scannerImage.tag="${scanner_tag##*:}" \
  --set clamav.scannerImage.digest="$scanner_digest" >/dev/null || die "helm could not install the worker"

say "waiting for ClamAV, a few minutes the first time"
wait_ready
for i in $(seq 200); do
  ! kubectl -n packstation-worker logs deployment/packstation-worker | grep -q 'the scanner works' || break
  [ "$i" != 200 ] || die "the scanner does not work, see the log of packstation-worker"
  sleep 3
done

if [ ! -f "$state/samples" ]; then
  say "sample files"
  sign_in uwe; sign_in rita
  # A release can only name a group that Packstation has seen.
  sign_in carl
  upload() { # name, content, expected state: sets $file
    local i now
    if [ -f "$state/sample-$1" ]; then file=$(cat "$state/sample-$1"); else
      file=$(json uwe POST submissions "{\"filename\": \"$1\"}" | field id)
      printf '%s' "$2" | api uwe PUT "submissions/$file/content" -H 'Content-Type: application/octet-stream' --data-binary @- >/dev/null
      echo "$file" >"$state/sample-$1"
    fi
    for i in $(seq 120); do
      now=$(api uwe GET "submissions/$file" | field state)
      case $now in "$3" | RELEASED) echo "$1: $now"; return ;; esac
      sleep 2
    done
    die "$1 is $now, not $3"
  }
  upload quarterly-report.txt "A harmless example. It waits for a releaser." PENDING_RELEASE
  # The EICAR test file, in two parts so that virus scanners leave this script alone.
  upload eicar.txt 'X5O!P%@AP[4\PZX54(P^)7CC)7}$''EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' REJECTED
  upload project-plan.txt "A harmless example. Released to the project team and Northwind." PENDING_RELEASE
  if [ "$(api rita GET "submissions/$file" | field state)" = PENDING_RELEASE ]; then
    evaluation=$(api rita GET "submissions/$file" | grep -o 'evl_[A-Za-z0-9]*' | head -1)
    # Without a date, the release ends after a day.
    until=$(date -u -d '+60 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+60d +%Y-%m-%dT%H:%M:%SZ)
    json rita POST "submissions/$file/release" "{\"evaluation_id\": \"$evaluation\", \"audience\": {\"groups\": [\"/project-team\", \"northwind:/staff\"]}, \"expires_at\": \"$until\", \"reason\": \"Sample\"}" >/dev/null
  fi
  for i in $(seq 60); do
    [ "$(api rita GET "submissions/$file" | field state)" != RELEASED ] || break
    [ "$i" != 60 ] || die "project-plan.txt was not released"
    sleep 2
  done
  echo "project-plan.txt: released"
  touch "$state/samples"
fi

password_of() { cat "$secrets/user-$1"; }
cat >"$state/sign-in.txt" <<TEXT
Packstation, for tests only

Open $APP
Upload only small files, up to 20 MB. ClamAV has little memory here.

The certificates are from a CA of this cluster, so the browser warns. Accept the warning for
$APP and for $SSO, or import $secrets/ca.crt.

Button "Example Corp":
  anna  $(password_of anna)  admin
  uwe   $(password_of uwe)  uploads
  rita  $(password_of rita)  releases
  carl  $(password_of carl)  downloads what was released to the project team
Button "Northwind":
  pat   $(password_of pat)  works at Northwind, downloads what was released to its staff

Use a private window for each person: Keycloak keeps you signed in after you sign out of Packstation.

Local user: open $APP/setup with this code to choose a password and connect an authenticator app.
The code works once, for 3 days.
  ada   $(cat "$state/setup-code")

Keycloak admin console: $SSO/admin/
  admin  $(cat "$secrets/keycloak-admin")
TEXT

say "ready"
echo "Open:     $APP"
echo "Sign in:  $state/sign-in.txt"
echo "Cluster:  export KUBECONFIG=$KUBECONFIG"
