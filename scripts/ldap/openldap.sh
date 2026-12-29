#!/bin/sh
# Serves a directory for dc=example,dc=test. usage: openldap.sh PASSWORD [users], with ca.pem, cert.pem and key.pem in /tls
# It is empty, or has the users of make dev, all with this password.
set -eu
mkdir /tmp/db
sed "s/PASSWORD/$1/" /slapd.conf >/tmp/slapd.conf
[ "${2:-}" != users ] || sed "s/PASSWORD/$1/" /users.ldif | slapadd -f /tmp/slapd.conf
exec slapd -d none -f /tmp/slapd.conf -h 'ldap:/// ldaps:///'
