#!/usr/bin/env bash
# Starts the node after stop.sh or a restart of the computer.
. "$(dirname "$0")/lib.sh"
need kubectl "$ENGINE"
[ -f "$KUBECONFIG" ] || die "there is no cluster, run up.sh"
"$ENGINE" start "$NODE" >/dev/null || die "cannot start $NODE"
limit_node
# Right after the start, the API still has the state from before.
sleep 30
wait_ready
echo "ready, see $state/sign-in.txt"
