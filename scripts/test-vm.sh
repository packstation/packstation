#!/usr/bin/env bash
# Follows docs/deployment.md in a virtual machine with Fedora, SELinux and Podman without root: starts Packstation, scans and
# releases a file, and restarts the machine. Without a login, it must then scan again and still have the file.
#
#   IMAGE=packstation:dev scripts/test-vm.sh compose|kube
#
# After a failure, the logs of the machine are in dist/vm-compose or dist/vm-kube.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
# shellcheck source=scripts/deployment-checks.sh
. scripts/deployment-checks.sh

IMAGE=${IMAGE:?set it to the image to test}
mode=${1:-}
[[ $mode = compose || $mode = kube ]] || { echo "usage: scripts/test-vm.sh compose|kube" >&2; exit 2; }
FEDORA=https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
FEDORA_SHA256=50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0
COMPOSE_IMAGE=docker.io/docker/compose-bin:v5.8.1
DEX=ghcr.io/dexidp/dex:v2.46.1
[ -w /dev/kvm ] || fail "this user cannot open /dev/kvm"

dir=$(mktemp -d)
out=$root/dist/vm-$mode
machine=
up= # the machine answers
mkdir -p "$root/dist"
vm() { # a command for the shell in the machine
  ssh -i "$dir/key" -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR packstation@127.0.0.1 "$@"
}
denied() { # prints what SELinux has refused. ausearch fails if there is nothing.
  vm 'sudo ausearch --input-logs -m avc,user_avc,selinux_err -i 2>/dev/null || true' </dev/null
}
# shellcheck disable=SC2317,SC2329 # the trap calls it
cleanup() {
  status=$?
  trap '' TERM INT
  if [ "$status" != 0 ]; then
    mkdir -p "$out"
    cp "$dir/console.log" "$out/" 2>/dev/null || true
    if [ -n "$up" ]; then
      vm 'sudo journalctl --no-pager' </dev/null >"$out/journal.log" 2>&1 || true
      denied >"$out/selinux.log" 2>&1 || true
      # shellcheck disable=SC2016 # for the shell in the machine
      vm 'podman ps -a; for c in $(podman ps -a --format "{{.Names}}"); do echo "--- $c"; podman logs "$c" 2>&1; done' </dev/null >"$out/containers.log" 2>&1 || true
    fi
    # The logs are public. Join tokens are not in them, but it costs nothing to make sure.
    sed -i 's/pkj_[A-Za-z0-9_-]*/pkj_.../g' "$out"/* || true
    tail -30 "$out/containers.log" >&2 2>/dev/null || tail -30 "$out/console.log" >&2 || true
    echo "the logs are in ${out#"$root/"}" >&2
  fi
  [ -z "$machine" ] || kill "$machine" 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
wait_for() { # seconds, what, a command that succeeds then
  local end=$((SECONDS + $1))
  until "${@:3}"; do
    [ $SECONDS -lt $end ] || fail "waited too long: $2"
    sleep 1
  done
}
container() { # service
  if [ "$mode" = compose ]; then echo "packstation-$1-1"; else
    case $1 in
      database) echo packstation-database-postgres ;;
      *) echo "packstation-$1-packstation" ;;
    esac
  fi
}
sql() { vm "podman exec $(container database) psql -At packstation -c $(printf %q "$1")" </dev/null; }

# The files of the guide, with the changes for a test
cp -R deploy "$dir/deploy"
cd "$dir"
prepare http://dex:5556/dex
ssh_port=$((port - 10000)) dex_port=$((port + 10000)) dex=http://127.0.0.1:$((port + 10000))/dex
sed -i 's#- cp /etc/clamav/packstation\.\* .*#- "rm -f /var/lib/clamav/main* \&\& cp /etc/clamav/packstation.* /var/lib/clamav/ \&\& exec sleep infinity"#' ../deploy/kube/signatures.yaml
grep -q 'sleep infinity' ../deploy/kube/signatures.yaml || fail "signatures.yaml still downloads"
[[ $IMAGE = */* ]] || IMAGE=localhost/$IMAGE
setting PACKSTATION_IMAGE "$IMAGE"
cat >compose.yaml <<TEXT
services:
  nginx:
    volumes: ["../../site/nginx.conf:/etc/nginx/conf.d/default.conf:ro,z"]
TEXT
cp -r . ../site-worker # the same with a worker, for later
(cd ../site-worker && parts central worker && no_downloads "$only_new" >>compose.yaml)
cd "$root"

# The machine
image=dist/${FEDORA##*/}
[ -e "$image" ] || { curl -fsSL --retry 3 -o "$dir/image" "$FEDORA" && mv "$dir/image" "$image"; }
echo "$FEDORA_SHA256  $image" | sha256sum -c --quiet || fail "$image is another file"
qemu-img create -q -f qcow2 -F qcow2 -b "$root/$image" "$dir/disk" 20G
ssh-keygen -q -t ed25519 -N '' -f "$dir/key"
mkdir "$dir/seed"
echo 'instance-id: packstation' >"$dir/seed/meta-data"
cat >"$dir/seed/user-data" <<TEXT
#cloud-config
users:
  - name: packstation
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$dir/key.pub")"]
packages: [podman, audit]
TEXT
qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 5G -display none -monitor none -serial "file:$dir/console.log" \
  -drive "if=virtio,file=$dir/disk" -drive "if=virtio,format=raw,readonly=on,file.driver=vvfat,file.dir=$dir/seed,file.label=cidata" \
  -nic "user,model=virtio,hostfwd=tcp:127.0.0.1:$ssh_port-:22,hostfwd=tcp:127.0.0.1:$port-:$port,hostfwd=tcp:127.0.0.1:$dex_port-:$dex_port" &
machine=$!
# shellcheck disable=SC2317,SC2329 # wait_for calls it
answers_ssh() { kill -0 "$machine" 2>/dev/null || fail "the machine has stopped"; vm true </dev/null 2>/dev/null; }
wait_for 180 "the machine starts" answers_ssh
up=1
vm 'cloud-init status --wait' </dev/null >"$dir/log" || fail "cloud-init: $(cat "$dir/log")"
[ "$(vm getenforce </dev/null)" = Enforcing ] || fail "SELinux is not enforcing"
# shellcheck disable=SC2016 # for the shell in the machine
echo "ok    the machine runs: $(vm '. /etc/os-release; echo "$PRETTY_NAME, $(podman --version), kernel $(uname -r)"' </dev/null)"

# The guide, as a normal user
tar -C "$dir" -c deploy site | vm tar -x
podman save "$IMAGE" 2>/dev/null | vm 'podman load -q' >/dev/null
# shellcheck disable=SC2016 # for the shell in the machine
vm 'systemctl --user enable podman-restart.service && sudo loginctl enable-linger "$USER"' </dev/null 2>/dev/null
if [ "$mode" = compose ]; then
  id=$(podman create "$COMPOSE_IMAGE" /none)
  podman cp "$id:/docker-compose" "$dir/docker-compose"
  podman rm "$id" >/dev/null
  vm 'cat >docker-compose && chmod 755 docker-compose && systemctl --user enable --now podman.socket' <"$dir/docker-compose" 2>/dev/null
  c() { vm "cd site && DOCKER_HOST=unix://\$XDG_RUNTIME_DIR/podman/podman.sock ~/docker-compose --progress quiet $*" </dev/null; }
  run() { c run --rm central "$@"; }
  start_central() { c up -d; }
  start_worker() { tar -C "$dir/site-worker" -c .env compose.yaml | vm tar -x -C site; c up -d; }
  network=packstation_public
else
  play() { vm "cd site && ../deploy/kube/play.sh $*" </dev/null; }
  run() { play run "$@"; }
  start_central() { play central; }
  start_worker() { play worker; }
  network=packstation-public
fi
run init --admin-group research/admins
run grant --role submitter --group research
run grant --role releaser --group research/releasers
start_central
# The identity provider is a part of the test, and has to come back too.
vm "podman run -d --name dex --restart always --network $network:alias=dex -p $dex_port:5556 -v ~/site/dex.yaml:/etc/dex/config.yaml:ro,Z $DEX dex serve /etc/dex/config.yaml" </dev/null >/dev/null
# shellcheck disable=SC2317,SC2329 # wait_for calls it
serves() { curl -fs -m 5 --fail-early "$url/readyz" "$dex/.well-known/openid-configuration" >/dev/null; }
api() { # person, path, options of curl
  curl -fsS -H "Authorization: Bearer $(token "$1")" "${@:3}" "$url/api/v1$2"
}
# central can start before the identity provider, and then asks it again after a pause.
# shellcheck disable=SC2317,SC2329 # wait_for calls it
signed_in() { api uma /me >/dev/null 2>&1; }
wait_for 120 "Central Packstation is ready" serves
# shellcheck disable=SC2016 # for the shell in the machine
open_on() { vm 'for a in 127.0.0.1 $(hostname -I); do ! timeout 2 bash -c "</dev/tcp/$a/9443" 2>/dev/null || echo "$a"; done | paste -sd" "' </dev/null; }
address=$(vm 'ip -4 route get 1.1.1.1' </dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p')
[ -z "$(open_on)" ] || fail "without a setting, port 9443 is open on $(open_on)"
if [ "$mode" = compose ]; then
  vm 'cat >>site/compose.yaml' <<<"  central: {ports: [\"$address:9443:9443\"]}"
else
  vm 'cat >>site/.env' <<<"PLAY_CENTRAL_OPTIONS=--publish $address:9443:9443"
fi
start_central
wait_for 120 "Central Packstation is ready again" serves
[ "$(open_on)" = "$address" ] || fail "port 9443 is open on $(open_on), not only on $address"
echo "ok    port 9443 is closed, and with the setting open only on one address"
wait_for 180 "people can sign in" signed_in
allow_old_signatures >/dev/null
read -r _ join <<<"$(register scanner-1)"
[ -n "$join" ] || fail "there is no join token"
vm 'install -T -m 644 /dev/stdin site/secrets/worker/join-token' <<<"$join"
start_worker
echo "ok    Packstation is started as in the guide"

json=(-H 'Content-Type: application/json')
# shellcheck disable=SC2317,SC2329 # wait_for calls it
state() { [ "$(api uma "/submissions/$submission" | jq -r .state)" = "$1" ]; }
scan
submission=$(api uma /submissions "${json[@]}" -d '{"filename": "kept.txt"}' | jq -r .id)
head -c 1M /dev/urandom >"$dir/kept"
api uma "/submissions/$submission/content" -X PUT -H 'Content-Type: application/octet-stream' -T "$dir/kept" >/dev/null
wait_for 180 "the file is scanned" state PENDING_RELEASE
evaluation=$(api rob "/submissions/$submission" | jq -r .evaluation.id)
api rob "/submissions/$submission/release" "${json[@]}" -d "{\"evaluation_id\": \"$evaluation\", \"audience\": {\"uploader\": true}, \"reason\": \"Checked\"}" >/dev/null
wait_for 60 "the file is released" state RELEASED
release=$(api uma "/submissions/$submission" | jq -r .release_id)
same() { api uma "/releases/$release/content" | cmp -s - "$dir/kept" || fail "the download is another file $1"; }
same "before the restart"
echo "ok    a file is scanned, released and downloaded"

# A real restart. There is no login until everything has worked.
boot=$(vm cat /proc/sys/kernel/random/boot_id </dev/null)
vm 'sudo systemctl reboot' </dev/null >/dev/null 2>&1 || true
# shellcheck disable=SC2317,SC2329 # wait_for calls it
away() { ! serves; }
wait_for 120 "the machine goes down" away
began=$SECONDS
wait_for 300 "Packstation is back after the restart" serves
echo "ok    Packstation is back $((SECONDS - began)) s after the restart, without a login"
wait_for 180 "people can sign in after the restart" signed_in
echo "ok    people can sign in $((SECONDS - began)) s after the restart"
same "after the restart"
scan clean
echo "ok    after the restart, it scans again and still has the released file"
[ "$(vm cat /proc/sys/kernel/random/boot_id </dev/null)" != "$boot" ] || fail "the machine was not restarted"

# SELinux
[ "$(vm getenforce </dev/null)" = Enforcing ] || fail "SELinux is not enforcing after the restart"
vm 'podman ps --format "{{.Names}}" | xargs podman inspect --format "{{.Name}} {{.ProcessLabel}}"' </dev/null >"$dir/labels"
[ "$(grep -c ':container_t:' "$dir/labels")" = "$(wc -l <"$dir/labels")" ] || fail "SELinux does not confine all containers: $(cat "$dir/labels")"
denied >"$dir/denied"
! grep container "$dir/denied" || fail "SELinux has refused something to a container"
# The same question must find something after a container has read a file that is not for it.
# shellcheck disable=SC2016 # for the shell in the machine
! vm 'echo x >not-for-containers && podman run --rm -v ~/not-for-containers:/x:ro --entrypoint cat "$(podman inspect '"$(container database)"' --format "{{.Image}}")" /x' </dev/null >/dev/null 2>&1 || fail "a container can read a file without the label for containers"
sleep 1
denied | grep container >/dev/null || fail "the audit log does not show what SELinux refuses"
echo "ok    SELinux confines all containers, and has refused nothing to them"
