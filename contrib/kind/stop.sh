#!/usr/bin/env bash
# Stops the node and keeps all data. start.sh starts it again.
. "$(dirname "$0")/lib.sh"
need "$ENGINE"
# Stop the pods first, so that the database shuts down properly.
"$ENGINE" exec "$NODE" sh -c 'systemctl stop kubelet && crictl ps -q | xargs -r crictl stop --timeout 30' >/dev/null || die "cannot stop the pods"
"$ENGINE" stop -t 30 "$NODE" >/dev/null || die "cannot stop $NODE"
echo "stopped"
