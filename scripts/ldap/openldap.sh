#!/bin/sh
# Serves an empty directory for dc=example,dc=test. usage: openldap.sh PASSWORD, with ca.pem, cert.pem and key.pem in /tls
set -eu
mkdir /tmp/db
sed "s/PASSWORD/$1/" /slapd.conf >/tmp/slapd.conf
exec slapd -d none -f /tmp/slapd.conf -h 'ldap:/// ldaps:///'
