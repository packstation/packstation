# For up.sh, down.sh, start.sh and stop.sh.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
state=$here/.state
CLUSTER=${CLUSTER:-packstation} MEMORY=${MEMORY:-4g} CPUS=${CPUS:-4}
NODE=$CLUSTER-control-plane
# The engine of the last up.sh, unless ENGINE is set.
[ -n "${ENGINE:-}" ] || { [ -f "$state/engine" ] && ENGINE=$(cat "$state/engine") || ENGINE=podman; }
export KUBECONFIG=$state/kubeconfig
[ "$ENGINE" = docker ] || export KIND_EXPERIMENTAL_PROVIDER=$ENGINE

say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }
need() { local tool; for tool in "$@"; do command -v "$tool" >/dev/null || die "$tool is not installed"; done; }
exists() { kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; }

# Limits the node and checks that the limit is in force.
limit_node() {
  local bytes
  "$ENGINE" update --memory "$MEMORY" --memory-swap "$MEMORY" --cpus "$CPUS" "$NODE" >/dev/null || die "cannot limit the node"
  bytes=$("$ENGINE" exec "$NODE" cat /sys/fs/cgroup/memory.max)
  [ "$bytes" != max ] || die "the memory limit of the node is not in force"
  echo "node: $((bytes / 1048576)) MB, $CPUS CPUs"
}

wait_ready() {
  local i ns
  for i in $(seq 90); do kubectl get --raw /readyz >/dev/null 2>&1 && break; sleep 2; done
  for ns in kube-system local-path-storage packstation keycloak s3 packstation-worker; do
    for i in $(kubectl -n "$ns" get deployment -o name); do
      kubectl -n "$ns" rollout status "$i" --timeout 10m >/dev/null || die "$ns $i is not ready"
    done
  done
  kubectl wait --for=condition=Ready pod --all --all-namespaces --timeout 10m >/dev/null || die "not all pods are ready"
}
