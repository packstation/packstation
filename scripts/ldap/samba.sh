#!/bin/sh
# Creates the domain example.test and serves it. usage: samba.sh PASSWORD [users], with ca.pem, cert.pem and key.pem in /tls
# With users, it has the users of make dev, all with this password.
set -eu
install -m 600 /tls/key.pem /tls/cert.pem /tls/ca.pem -Dt /var/lib/samba/private/packstation
# The access lists of files go into a database, because only root of the host can write the attribute for them.
samba-tool domain provision --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$1" \
  --option=posix:eadb=/var/lib/samba/private/eadb.tdb \
  --option='tls keyfile=/var/lib/samba/private/packstation/key.pem' \
  --option='tls certfile=/var/lib/samba/private/packstation/cert.pem' \
  --option='tls cafile=/var/lib/samba/private/packstation/ca.pem' >/tmp/provision.log 2>&1 || { cat /tmp/provision.log >&2; exit 1; }
if [ "${2:-}" = users ]; then
  samba-tool user create search "$1" >/dev/null
  for user in ada:Ada rob:Rob uma:Uma; do
    samba-tool user create "${user%:*}" "$1" --given-name="${user#*:}" --surname=Example --mail-address="${user%:*}@example.org" >/dev/null
  done
  for group in admins:ada releasers:rob research:uma; do
    samba-tool group add "${group%:*}" >/dev/null
    samba-tool group addmembers "${group%:*}" "${group#*:}" >/dev/null
  done
fi
exec samba -F --no-process-group --debug-stdout
