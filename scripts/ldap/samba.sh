#!/bin/sh
# Creates the domain example.test and serves it. usage: samba.sh PASSWORD, with ca.pem, cert.pem and key.pem in /tls
set -eu
install -m 600 /tls/key.pem /tls/cert.pem /tls/ca.pem -Dt /var/lib/samba/private/packstation
# The access lists of files go into a database, because only root of the host can write the attribute for them.
samba-tool domain provision --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$1" \
  --option=posix:eadb=/var/lib/samba/private/eadb.tdb \
  --option='tls keyfile=/var/lib/samba/private/packstation/key.pem' \
  --option='tls certfile=/var/lib/samba/private/packstation/cert.pem' \
  --option='tls cafile=/var/lib/samba/private/packstation/ca.pem' >/tmp/provision.log 2>&1 || { cat /tmp/provision.log >&2; exit 1; }
exec samba -F --no-process-group --debug-stdout
