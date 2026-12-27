# Configuration

Packstation reads its settings from a YAML file. Name the file with `--config`, or set `PACKSTATION_CONFIG`.

Every setting also has an environment variable, which overrides the file. Use environment variables for passwords and keys, so they do not end up in the file. A misspelled setting in the file is an error, and Packstation does not start.

## Server

| Setting | Variable | Default | Description |
|---|---|---|---|
| `listen` | `PACKSTATION_LISTEN` | `127.0.0.1:8080` | Address of the API |
| `log.level` | `PACKSTATION_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.format` | `PACKSTATION_LOG_FORMAT` | `text` | `text` or `json` |
| `trustedProxies` | `PACKSTATION_TRUSTED_PROXIES` | | Addresses or networks of your reverse proxies, for example `10.0.0.5` or `10.0.0.0/24` |

In a variable that takes a list, separate the entries with commas.

> [!WARNING]
> Packstation serves plain HTTP. If others need to reach it, put a reverse proxy with TLS in front. Add its address to `trustedProxies`. Otherwise every audit event shows the address of the proxy instead of the address of the person.

## Database

Packstation needs PostgreSQL and two database users. The owner creates and updates the tables. The server uses the other one, which cannot change audit events. If you give the server a user that can, it does not start.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `database.url` | `PACKSTATION_DATABASE_URL` | | URL for the user the server runs as |
| `database.migrationUrl` | `PACKSTATION_DATABASE_MIGRATION_URL` | | URL for the owner. Only `packstation migrate` uses it. |

See [Getting started](getting-started.md#start-packstation) for the commands that create both users.

## Sign-in

| Setting | Variable | Default | Description |
|---|---|---|---|
| `auth.oidc.issuer` | `PACKSTATION_OIDC_ISSUER` | | URL of the identity provider, exactly as in its tokens |
| `auth.oidc.apiAudiences` | `PACKSTATION_OIDC_API_AUDIENCES` | | A token must be issued for one of these audiences (`aud`) |
| `auth.oidc.userIdClaim` | `PACKSTATION_OIDC_USER_ID_CLAIM` | `sub` | Claim that identifies a user and never changes. For Entra ID, use `oid`. |
| `auth.oidc.groupsClaim` | `PACKSTATION_OIDC_GROUPS_CLAIM` | `groups` | Claim with the groups of the user |
| `auth.oidc.allowHttp` | `PACKSTATION_OIDC_ALLOW_HTTP` | `false` | Allows an `http://` issuer. Use it only for tests. |

See [Sign-in](sign-in.md) for how to set up the provider.

## Storage

Packstation keeps files in two stores. `storage.quarantine` holds files that are not released, and `storage.release` holds the released copies. Each store is a directory or an S3 bucket.

| | Directory | S3 bucket |
|---|---|---|
| Use it for | One server with a local disk | Files on another server, or more space than one disk |
| You need | An existing directory | An existing bucket that holds nothing else |

If you are not sure, start with directories. The two stores must be separate: two directories that are not inside each other, or two buckets.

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

## Health checks

| Address | Answer |
|---|---|
| `/healthz` | `204` while the process runs |
| `/readyz` | `204` when Packstation can reach the database and both stores, otherwise `503`. The log says what cannot be reached. |

Neither address needs a token.
