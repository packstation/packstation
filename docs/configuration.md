# Configuration

Packstation reads its settings from a YAML file. Pass the file with `--config`, or set `PACKSTATION_CONFIG`.

Almost every setting also has an environment variable, which overrides the file. The exceptions are [additional identity providers](#additional-identity-providers) and the [LDAP directory](#ldap-directory). Packstation does not start if the file contains an unknown setting or more than one YAML document.

## Passwords and keys

Keep each secret in a file of its own, and set the variable with the `_FILE` suffix to the path of that file. This works with the secrets of Podman, Docker, systemd and Kubernetes:

```bash
PACKSTATION_DATABASE_URL_FILE=/run/secrets/database-url
```

These settings support it:

| Setting | Variable |
|---|---|
| `database.url` | `PACKSTATION_DATABASE_URL_FILE` |
| `database.migrationUrl` | `PACKSTATION_DATABASE_MIGRATION_URL_FILE` |
| `auth.oidc.clientSecret` | `PACKSTATION_OIDC_CLIENT_SECRET_FILE` |
| `storage.quarantine.s3.accessKey` | `PACKSTATION_QUARANTINE_S3_ACCESS_KEY_FILE` |
| `storage.quarantine.s3.secretKey` | `PACKSTATION_QUARANTINE_S3_SECRET_KEY_FILE` |
| `storage.release.s3.accessKey` | `PACKSTATION_RELEASE_S3_ACCESS_KEY_FILE` |
| `storage.release.s3.secretKey` | `PACKSTATION_RELEASE_S3_SECRET_KEY_FILE` |
| `worker.joinToken` | `PACKSTATION_WORKER_JOIN_TOKEN_FILE` |
| [HTTP proxy](#http-proxy) | `HTTPS_PROXY_FILE` |

- A trailing newline in the file is ignored.
- Packstation does not start if the file is missing or empty, or if the variable without `_FILE` is set too. Only `HTTPS_PROXY` can be set as well, and is then ignored.
- Packstation reads the files when it starts. Restart it after you change a secret.

## Server

| Setting | Variable | Default | Description |
|---|---|---|---|
| `listen` | `PACKSTATION_LISTEN` | `127.0.0.1:8080` | Address of the API. Use `:8443` to listen on all addresses, or `unix:///run/packstation/http.sock` for a reverse proxy on the same host. |
| `log.level` | `PACKSTATION_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.format` | `PACKSTATION_LOG_FORMAT` | `text` | `text` or `json` |
| `trustedProxies` | `PACKSTATION_TRUSTED_PROXIES` | | Addresses or networks of your reverse proxies, for example `10.0.0.5` or `10.0.0.0/24` |

In a variable that takes a list, separate the entries with commas.

Over a Unix socket, Packstation takes the address of the client from the last entry of `X-Forwarded-For`. If the header is missing or invalid, the address is unknown.

> [!WARNING]
> Any process that can open the socket can spoof the client address. Only the user and the group of Packstation can open it (mode `0660`), so add only the proxy to this group.

## TLS

Without TLS, Packstation serves plain HTTP, so tokens and files are sent unencrypted. In production, use one of these options:

- **TLS in Packstation:** set both files.
- **TLS in a reverse proxy:** add the proxy to `trustedProxies`. Otherwise audit events contain the IP address of the proxy instead of the client. See [Use your own reverse proxy](compose.md#use-your-own-reverse-proxy). If the proxy supports it, turn on the key exchange `X25519MLKEM768`.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `tls.certFile` | `PACKSTATION_TLS_CERT_FILE` | | PEM file with the certificate, followed by the intermediate certificates |
| `tls.keyFile` | `PACKSTATION_TLS_KEY_FILE` | | PEM file with the private key |
| `tls.hstsMaxAge` | `PACKSTATION_TLS_HSTS_MAX_AGE` | | How long browsers only use HTTPS for your host name, for example `24h`. See [HSTS](#hsts). |

Packstation does not request certificates. Use certbot or your internal CA. A renewed certificate is used within 10 seconds, without a restart. If the new files cannot be used, Packstation logs an error and keeps the old certificate.

TLS 1.2 and 1.3 are supported.

### HSTS

With `tls.hstsMaxAge`, Packstation sends the header `Strict-Transport-Security`. Browsers then open your host name only over HTTPS. It is off by default, and also works with TLS in a reverse proxy.

1. **Start with a day.** Set `tls.hstsMaxAge` to `24h`, and restart Packstation.
2. **Increase it to a year** with `8760h` if everything works for a few days.

- **It applies to the host name on all ports.** If another service on the same host name only has HTTP, browsers can't open it anymore.
- **Users can't skip a certificate warning anymore.** If your certificate expires, they can't open Packstation until you replace it.
- **Set it in one place only.** If your reverse proxy already sends the header, don't set `tls.hstsMaxAge`.

To turn it off, set `0s`. A browser forgets the old value the next time it opens Packstation, so keep `0s` for as long as the old value was. If you only remove the setting, browsers keep the old value until it expires.

### Trust a private CA

Packstation trusts the public CAs in its image. If your identity provider, LDAP server or S3 server has a certificate from a private CA, for example the CA of your company, add this CA. Otherwise the connection fails with `certificate signed by unknown authority`.

1. **Save the CA certificate** as a PEM file. With Compose and `podman kube play`, use the directory `site/ca`, for example `site/ca/company-ca.crt`. All users need read permission for the file. It is not a secret.
2. **Restart Packstation.** It reads the certificates only at the start, so restart it after every change in the directory.

Without these files, use a directory of its own and set the environment variable `SSL_CERT_DIR` to its path.

The public CAs stay trusted, unless you also set `SSL_CERT_FILE`.

For the database, set `sslrootcert` in the [connection URL](#encryption). Workers don't need this setting: they use the [CA of Packstation](#internal-port).

## Internal port

Workers connect to a port of their own, which has no pages and no API for users. Packstation issues their certificates itself, with a private CA.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `internal.listen` | `PACKSTATION_INTERNAL_LISTEN` | | Address of the port, for example `:9443` |
| `keysDir` | `PACKSTATION_KEYS_DIR` | | Directory for the CA (`ca.pem`) and the key for [local users](sign-in.md#local-users) (`local.key`). `packstation init` creates both, and keeps files that are already there. To start `packstation serve` before `packstation init`, create them with `packstation ca create`. |

Set both or neither. Without them, you cannot register [workers](workers.md). If `ca.pem` is missing or unusable, Packstation does not start.

- `ca.pem` contains the private key. Include it in your backup, and keep it readable only for the user that runs Packstation (mode `0600`). Packstation refuses the file otherwise.
- If it is stolen or lost, [replace the CA](workers.md#replace-the-ca). The CA expires after 10 years.
- Do not open the port to the internet.
- A load balancer in front of it must pass the TLS connection through. The port accepts only TLS 1.3 with the key exchange `X25519MLKEM768`, and only certificates from this CA.

## Database

Packstation needs PostgreSQL 16 or newer. It is tested with 16 to 19, and the files for Compose and Podman use 18. Packstation connects with two database users: an owner for migrations, and a runtime user without permission to change audit events. The server does not start if the runtime user has that permission.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `database.url` | `PACKSTATION_DATABASE_URL` | | URL for the user the server runs as |
| `database.migrationUrl` | `PACKSTATION_DATABASE_MIGRATION_URL` | | URL for the owner. Only `packstation migrate` uses it. Don't set it for the server. The server logs a warning if it is set. |

Create both users and the database as an administrator of PostgreSQL. Then run `packstation migrate`, now and after each update of Packstation. The server does not start with tables of another version.

```sql
CREATE ROLE packstation_owner LOGIN PASSWORD 'change-me-too';
CREATE ROLE packstation LOGIN PASSWORD 'change-me';
CREATE DATABASE packstation OWNER packstation_owner;
```

### Encryption

If PostgreSQL runs on another host, both URLs need `sslmode`. Without it, Packstation does not start.

| `sslmode` | Encrypted | Checks the server | |
|---|---|---|---|
| `verify-full` | yes | certificate and name | Recommended |
| `verify-ca` | yes | certificate | Logs a warning |
| `require` | yes | no | Logs a warning. With `sslrootcert`, it works like `verify-ca`. |
| `prefer`, `allow` | only if the server supports it | no | Logs a warning |
| `disable` | no | no | Logs a warning |

If the certificate is from an internal CA, also add `sslrootcert` with the path of the CA file:

```text
postgres://packstation:PASSWORD@db.example.org/packstation?sslmode=verify-full&sslrootcert=/etc/packstation/db-ca.pem
```

A connection to `localhost` or over a Unix socket does not leave the host and needs no `sslmode`.

### Log in without a password

**With a client certificate,** add `sslcert` and `sslkey` to the URL. The common name (CN) of the certificate must be the database user:

```text
postgres://packstation@db.example.org/packstation?sslmode=verify-full&sslrootcert=/etc/packstation/db-ca.pem&sslcert=/etc/packstation/db.pem&sslkey=/etc/packstation/db.key
```

Set `ssl_ca_file` in PostgreSQL to the CA of the client certificates, and add this line to `pg_hba.conf`:

```text
hostssl packstation packstation,packstation_owner 10.0.0.5/32 cert
```

**Over a Unix socket,** PostgreSQL checks the operating system user that connects. Add the directory of the socket to the URL:

```text
postgres://packstation@/packstation?host=/run/postgresql
```

If the user of the operating system has the same name as the database user, `peer` is all you need in `pg_hba.conf`. For other names, add a map in `pg_ident.conf`:

```text
# pg_hba.conf
local packstation packstation,packstation_owner peer map=packstation

# pg_ident.conf: map, user of the operating system, database user
packstation packstation packstation
packstation packstation-admin packstation_owner
```

Run `packstation migrate` as `packstation-admin` and the server as `packstation`. If one user of the operating system can log in as both database users, the server could change audit events.

### Connections

Each instance opens up to 16 connections, and 4 more for workers if `internal.listen` is set. Make sure `max_connections` in PostgreSQL allows them. To change the 16, add `pool_max_conns` to `database.url`. The 4 for workers are separate, so that workers never slow down users.

If the database does not answer, each attempt to connect ends after 10 seconds. To change this, add `connect_timeout` with the number of seconds to `database.url` and `database.migrationUrl`.

**PgBouncer:** most installations do not need it, because Packstation has its own connection pool. If you use it, you need version 1.21 or newer:

1. Allow the two parameters that Packstation sets when it connects. Otherwise PgBouncer refuses the connection:

    ```ini
    ignore_startup_parameters = statement_timeout, jit
    ```

    Before version 1.24, also turn on prepared statements. Otherwise Packstation fails with `prepared statement "..." already exists`:

    ```ini
    max_prepared_statements = 200
    ```

2. PgBouncer ignores `statement_timeout` and `jit`, so set them for the user of the server in PostgreSQL:

    ```sql
    ALTER ROLE packstation SET statement_timeout = '10s';
    ALTER ROLE packstation SET jit = off;
    ```

    Open connections of PgBouncer keep the old values. Run `RECONNECT` in its admin console, or restart it.

3. Use the address of PostgreSQL, not of PgBouncer, in `database.migrationUrl`. `packstation migrate` uses a lock for its whole session, which does not work with transaction pooling.

Before you [restore the database](backup.md#restore), stop all instances of Packstation. PgBouncer keeps their connections open, so a running instance can use the restored database for up to 5 seconds before it detects the restore.

## Sign-in

| Setting | Variable | Default | Description |
|---|---|---|---|
| `auth.oidc.issuer` | `PACKSTATION_OIDC_ISSUER` | | URL of the identity provider, exactly as in its tokens |
| `auth.oidc.apiAudiences` | `PACKSTATION_OIDC_API_AUDIENCES` | | A token must be issued for one of these audiences (`aud`) |
| `auth.oidc.userIdClaim` | `PACKSTATION_OIDC_USER_ID_CLAIM` | `sub` | Claim with the permanent ID of the user. For Entra ID, use `oid`. |
| `auth.oidc.groupsClaim` | `PACKSTATION_OIDC_GROUPS_CLAIM` | `groups` | Claim with the groups of the user |
| `auth.oidc.clientId` | `PACKSTATION_OIDC_CLIENT_ID` | | Client for sign-in with a browser. Without it, only tokens are accepted. |
| `auth.oidc.clientSecret` | `PACKSTATION_OIDC_CLIENT_SECRET` | | Secret of this client |
| `auth.oidc.clientSecretFile` | `PACKSTATION_OIDC_CLIENT_SECRET_FILE` | | File with this secret. Can be used instead of `clientSecret`. |
| `auth.oidc.scopes` | `PACKSTATION_OIDC_SCOPES` | `openid`, `profile`, `email`, `offline_access` | Scopes to request when a user signs in with a browser |
| `auth.oidc.name` | `PACKSTATION_OIDC_NAME` | `single sign-on` | Name on the sign-in page. With several providers, also shown next to users. |
| `auth.oidc.groupPrefix` | `PACKSTATION_OIDC_GROUP_PREFIX` | | Text in front of the names of its groups, for example `partner:`. Up to 64 characters from `a-z`, `0-9` and `-`, then a colon. `local:`, `service:` and `ldap:` are reserved. |
| `auth.oidc.everyone` | `PACKSTATION_OIDC_EVERYONE` | `true` with one provider | Whether its users are in the group [`local:everyone`](roles.md#default-role). Required with several providers. |
| `auth.oidc.withoutEmail` | `PACKSTATION_OIDC_WITHOUT_EMAIL` | | With `separate`, users without an email address are treated as different people from all other users. See [Users without an email address](sign-in.md#users-without-an-email-address). |
| `auth.session.idle` | `PACKSTATION_SESSION_IDLE` | `1h` | A browser session ends after this time without a request. At least `5m`. |
| `auth.session.max` | `PACKSTATION_SESSION_MAX` | `12h` | A browser session ends after this time |
| `auth.oidc.allowHttp` | `PACKSTATION_OIDC_ALLOW_HTTP` | `false` | Allows `http://` for the issuer and its keys. Use it only for tests. |
| `auth.local.enabled` | `PACKSTATION_LOCAL_ENABLED` | `false` | Turns on [local users](sign-in.md#local-users). Also needs `ui.publicUrl`, and one of `tls.certFile`, `trustedProxies`, or a Unix socket in `listen`. Without `auth.oidc.issuer`, only they and service accounts can sign in. |
| `auth.local.keyFile` | `PACKSTATION_LOCAL_KEY_FILE` | `local.key` in `keysDir` | File with the key for the secrets of the authenticator apps: 32 bytes as base64. Required for local users without `keysDir`. |

Set up an identity provider, an LDAP directory or local users. You can combine them. See [Sign-in](sign-in.md).

### HTTP proxy

If Packstation can reach the identity provider only through an HTTP proxy, set `HTTPS_PROXY`:

```bash
HTTPS_PROXY=http://proxy.example.org:3128
```

If the proxy needs a password, save the URL in a file instead, and set `HTTPS_PROXY_FILE` to its path:

```text
http://user:password@proxy.example.org:3128
```

- Write special characters in the password as in a URL, for example `%23` for `#` and `%25` for `%`.
- The proxy applies to all identity providers. To connect to one of them directly, add its host name to `NO_PROXY`, for example `NO_PROXY=sso.example.org`.
- Packstation does not support proxies with NTLM or Kerberos.
- Connections to LDAP servers, S3, the database and ClamAV never use a proxy, and neither do workers.

### Additional identity providers

`auth.additionalProviders` is a list. Each entry has the settings of `auth.oidc` and an `id`. The `id` is required and is a part of the redirect URI. It can have up to 64 characters from `a-z`, `0-9` and `-`, but it can't be `default`.

If `groupPrefix` is not set or empty, it is the `id` with a colon, for example `external:`. With the `id` `local`, `service` or `ldap`, set another `groupPrefix`, because these prefixes are reserved.

There are no variables for the list. `auth.oidc` has to be set too. See [Several identity providers](sign-in.md#several-identity-providers) for an example.

### LDAP directory

There are no variables for these settings. Packstation supports one directory. See [LDAP](sign-in.md#ldap) for an example.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `auth.ldap.type` | | | `activeDirectory`, or `other` for all other servers. Required. |
| `auth.ldap.addresses` | | | Servers of the directory, for example `[ldaps://dc1.example.org, ldaps://dc2.example.org]`. If one doesn't respond, Packstation uses the next one. `ldap://` always uses StartTLS. Required. |
| `auth.ldap.searchAccount` | | | DN of an account that can read users and groups, also known as the bind DN. Active Directory also accepts `user@domain`. Required. |
| `auth.ldap.searchPasswordFile` | | | File with the password of this account. Packstation reads it again every 30 seconds. Required. |
| `auth.ldap.baseDn` | | | Where to search for users, for example `dc=example,dc=org`. Required. |
| `auth.ldap.name` | | `Directory` | Name on the sign-in page. Choose one that users know, for example the name of the company. |
| `auth.ldap.usernameAttribute` | | `sAMAccountName` for Active Directory, otherwise `uid` | Attribute with the username |
| `auth.ldap.emailAttribute` | | `mail` | Attribute with the email address |
| `auth.ldap.userFilter` | | All users | Only users who match this filter can sign in |
| `auth.ldap.groupBaseDn` | | `baseDn` | Where to search for groups |
| `auth.ldap.groupFilter` | | `(objectClass=groupOfNames)` | Filter for groups, for example `(objectClass=groupOfUniqueNames)`. Not for Active Directory. |
| `auth.ldap.memberAttribute` | | `member` | Attribute with the DNs of the members, `uniqueMember` for `groupOfUniqueNames`. Not for Active Directory. |
| `auth.ldap.everyone` | | `true` without an identity provider | Same as [`auth.oidc.everyone`](#sign-in). Required if an identity provider is configured too. |
| `auth.ldap.withoutEmail` | | | Same as [`auth.oidc.withoutEmail`](#sign-in) |
| `auth.ldap.failedSignIns.max` | | `3` | Wrong passwords per user that Packstation sends to the directory, from 1 to 100. See [Account lockout](sign-in.md#account-lockout). |
| `auth.ldap.failedSignIns.resetAfter` | | `1h` | Time without a failed sign-in after which they no longer count, from `1m` to `24h` |

`posixGroup` with `memberUid` isn't supported, because the attribute contains usernames instead of DNs.

## Browser

| Setting | Variable | Default | Description |
|---|---|---|---|
| `ui.publicUrl` | `PACKSTATION_UI_PUBLIC_URL` | | Address that users open, for example `https://packstation.example.org`. Required with `auth.oidc.clientId`, `auth.local.enabled` and `auth.ldap`. Use HTTPS, lower case, and no port 443 or slash at the end. |
| `ui.timeZone` | `PACKSTATION_UI_TIME_ZONE` | `UTC` | Time zone for times and dates on pages, for example `Europe/Berlin` |

## Storage

`storage.quarantine` holds uploaded files, and `storage.release` holds released copies. Each store is a directory or an S3 bucket.

| | Directory | S3 bucket |
|---|---|---|
| Use it for | One server with a local disk | Files on another server, or more space than one disk |
| You need | An existing directory | An existing bucket, used only for this store |

For a trial, use directories. For production, decide before the first upload, because no command moves the files later. The two stores must be separate: two directories that are not inside each other, or two buckets.

### Directory

| Setting | Variable | Default | Description |
|---|---|---|---|
| `storage.quarantine.path` | `PACKSTATION_QUARANTINE_PATH` | | Full path of the directory for quarantined files |
| `storage.release.path` | `PACKSTATION_RELEASE_PATH` | | Full path of the directory for released files |

### S3 bucket

The table shows the settings of the quarantine store. For the release store, use `storage.release` and variables that start with `PACKSTATION_RELEASE_`.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `storage.quarantine.s3.endpoint` | `PACKSTATION_QUARANTINE_S3_ENDPOINT` | | URL of the S3 server, for example `https://s3.example.org` |
| `storage.quarantine.s3.region` | `PACKSTATION_QUARANTINE_S3_REGION` | `us-east-1` | Region of the bucket |
| `storage.quarantine.s3.bucket` | `PACKSTATION_QUARANTINE_S3_BUCKET` | | Name of the bucket |
| `storage.quarantine.s3.accessKey` | `PACKSTATION_QUARANTINE_S3_ACCESS_KEY` | | Access key |
| `storage.quarantine.s3.secretKey` | `PACKSTATION_QUARANTINE_S3_SECRET_KEY` | | Secret key |
| `storage.quarantine.s3.allowHttp` | `PACKSTATION_QUARANTINE_S3_ALLOW_HTTP` | `false` | Allows an `http://` endpoint. Files are then sent unencrypted. |

> [!WARNING]
> Turn versioning off in both buckets. With versioning, a deleted file stays in the bucket. Packstation does not start if versioning is on.

## Uploads

| Setting | Variable | Default | Description |
|---|---|---|---|
| `uploads.maxBytes` | `PACKSTATION_UPLOADS_MAX_BYTES` | `2000000000` | Largest file in bytes. It cannot be larger than the default, because ClamAV cannot scan such files. |
| `uploads.maxOpen` | `PACKSTATION_UPLOADS_MAX_OPEN` | `100` | Maximum number of open submissions per user. A submission is open until it is released, rejected or cancelled. |
| `uploads.maxRunningPerUser` | `PACKSTATION_UPLOADS_MAX_RUNNING_PER_USER` | `10` | Maximum number of uploads that one user can run at the same time. Packstation rejects additional uploads with `429`. |
| `uploads.maxRunning` | `PACKSTATION_UPLOADS_MAX_RUNNING` | `50` | Maximum number of uploads that all users can run at the same time. Packstation rejects additional uploads with `503`. More uploads need more memory: if the quarantine is an S3 bucket, plan 20 MB for each one. The limit of 1.5 GB for Central Packstation in the files for Compose and Podman is enough for 50. Raise it too if you raise this value. |
| `uploads.maxUserBytes` | `PACKSTATION_UPLOADS_MAX_USER_BYTES` | `20000000000` | Maximum bytes of one user in quarantine. Packstation rejects an upload that would exceed it with `409`. |
| `uploads.maxTotalBytes` | `PACKSTATION_UPLOADS_MAX_TOTAL_BYTES` | `0` | Maximum bytes of all users in quarantine. `0` means no limit. When it is reached, Packstation rejects new uploads with `503`. |
| `uploads.minFreeBytes` | `PACKSTATION_UPLOADS_MIN_FREE_BYTES` | `5000000000` | Free space to keep on the disk of the quarantine directory. When it is reached, Packstation rejects new uploads with `503`. Not used with S3. |
| `uploads.timeout` | `PACKSTATION_UPLOADS_TIMEOUT` | `1h` | Time to complete an upload after the submission was created, from `5m` to `12h`. A running upload can use one of the `uploads.maxRunning` slots for this long. If it takes longer than `auth.session.idle`, the user can be signed out at the end, but the file is still stored. |
| `uploads.keepFinished` | `PACKSTATION_UPLOADS_KEEP_FINISHED` | `168h` | How long a file stays in quarantine after its submission was released, rejected or cancelled. If its release expires within this time, the file is kept for this long again, counted from the expiry. It counts toward the uploader's limits until it is deleted. A file in the release store stays for the same time after its release was revoked or has expired. Within this time after the expiry, a file can be [released again](release-queue.md#release-an-expired-file-again). Files with malware have their own setting, `uploads.keepMalware`. |
| `uploads.keepMalware` | `PACKSTATION_UPLOADS_KEEP_MALWARE` | `0` | How long a file stays in quarantine after it was [rejected because of malware](files.md#files-with-malware). `0` means that the next cleanup deletes it, at most an hour later. Files that a person rejected stay for `uploads.keepFinished`. |
| `uploads.keepWaiting` | `PACKSTATION_UPLOADS_KEEP_WAITING` | `720h` | How long a file can wait for a scan or a decision before Packstation [cancels it](files.md#files-that-wait-for-too-long). `0` means forever: files without a decision are never deleted and can fill the storage. If you shorten it, the new time also applies to files that are already waiting. |

If the quarantine is an S3 bucket, set `uploads.maxTotalBytes`. Packstation can't check the free space of a bucket.

Packstation cancels a submission if its file is not uploaded within `uploads.timeout`. Once an hour, it removes the files of finished submissions, and files without a record in the database after 24 hours. Cancelling a submission also stops its upload. If more than 100 files have no record, it removes none of them and logs an error, because the database and the bucket or directory probably do not belong together.

## Jobs

Packstation scans files and copies released files in jobs. A failed job is retried after 30 seconds, and each further pause is four times as long, up to one hour. If a worker stops responding, another one takes over its job after 5 minutes.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `jobs.maxScanTime` | `PACKSTATION_JOBS_MAX_SCAN_TIME` | `45m` | Longest time for one scan, with the time to send the file to the worker. At least 5m, and more than twice the [time limit of ClamAV](workers.md#results): after a restart of the worker, a scan can wait until the previous one has ended. Increase both if scans of large files time out. |
| `jobs.attempts` | `PACKSTATION_JOBS_ATTEMPTS` | `3` | Attempts before a job fails, from 1 to 10 |

## Metrics

| Setting | Variable | Default | Description |
|---|---|---|---|
| `metrics.listen` | `PACKSTATION_METRICS_LISTEN` | | Address of the port for Prometheus, for example `10.0.0.5:9090`. Without it, there are no metrics. |

The port has no sign-in, so open it only on an internal network. See [Monitoring](monitoring.md).

## Worker

These settings are for `packstation worker`. The worker reads only these settings, `log` and `metrics`, so don't give it the server settings. See [Workers](workers.md).

| Setting | Variable | Default | Description |
|---|---|---|---|
| `worker.url` | `PACKSTATION_WORKER_URL` | | Address of the internal port of Packstation, for example `https://packstation.internal:9443` |
| `worker.dir` | `PACKSTATION_WORKER_DIR` | | Directory for the certificate. It contains a private key. |
| `worker.joinToken` | `PACKSTATION_WORKER_JOIN_TOKEN` | | Join token. Needed for the first start, and to join again. |
| `worker.scanners` | `PACKSTATION_WORKER_SCANNERS` | | Name and address of the scanner. See below. |
| `worker.parallel` | `PACKSTATION_WORKER_PARALLEL` | `1` | Files to scan at the same time, from 1 to 8. ClamAV needs more memory for more files. See [Files at the same time](workers.md#files-at-the-same-time). |

`worker.scanners` is a list. It can only have one entry: run one worker for each scanner.

```yaml
worker:
  scanners:
    - name: clamav
      url: http://127.0.0.1:8000
```

- `name` is the name of the scanner, as registered and in the policy.
- `url` is its address. The scanner implements [api/scanner.yaml](../api/scanner.yaml). For ClamAV, this is the address of [scanner-clamav](workers.md#set-up-clamav), not of `clamd`.

As a variable: `PACKSTATION_WORKER_SCANNERS=clamav=http://127.0.0.1:8000`.

## Health checks

| Address | Response |
|---|---|
| `/healthz` | `204` while the process runs |
| `/readyz` | `204` when Packstation can reach the database and both stores, otherwise `503`. Check the log for the unreachable service. |

Neither address needs a token.
