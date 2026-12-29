#!/bin/sh
# Starts ClamAV when signatures.sh has copied the rules of Packstation and downloaded the signatures.
set -eu
trap 'exit 0' TERM INT # without it, the shell ignores a stop signal
rm -rf /var/log/clamav/* # files of scans before a crash. With a full disk, ClamAV can call an archive clean that it could not unpack.

say() { [ "${said:-}" = "$1" ] || echo "$1"; said=$1; } # each text once

for rules in packstation.ldb packstation.yar; do
  until cmp -s "/etc/clamav/$rules" "/var/lib/clamav/$rules"; do
    say "waiting for the current rules of Packstation. If this takes longer than a minute, start signatures again"
    sleep 1
  done
done

# The first policy does not accept a scan with old signatures. After 3 minutes, start anyway: there may be no internet.
days="$(date '+%d %b %Y')|$(date -d "@$(($(date +%s) - 86400))" '+%d %b %Y')"
for _ in $(seq 180); do
  ! head -qc 22 /var/lib/clamav/daily.c?d 2>/dev/null | grep -qE "$days" || break
  say "waiting up to 3 minutes for new signatures"
  sleep 1
done

# A scan goes on when the worker is restarted, so ClamAV needs one more than the worker.
threads=$((${PACKSTATION_WORKER_PARALLEL:-2} + 1))
[ "$threads" -ge 4 ] || threads=4
sed "s/^MaxThreads .*/MaxThreads $threads/" /etc/clamav/clamd.conf >/var/log/clamav/clamd.conf
exec clamd --config-file=/var/log/clamav/clamd.conf
