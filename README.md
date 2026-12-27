# Packstation

A secure file gateway: files are quarantined, inspected, and approved before anyone can download them.

Packstation is in early development. It does not accept files yet.

## Run it

You need the Go version in [go.mod](go.mod), PostgreSQL and an OpenID Connect provider such as Keycloak, Entra ID or Authentik. To try it out, start both in containers. [Dex](https://dexidp.io) is a small provider, here with one test user:

```bash
podman run -d --name packstation-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=postgres docker.io/library/postgres:17-alpine
podman run -d --name packstation-dex -p 127.0.0.1:5556:5556 -v ./scripts/dex.yaml:/etc/dex/config.yaml:ro,z ghcr.io/dexidp/dex:v2.46.1 dex serve /etc/dex/config.yaml
```

**1. Create the database and its two users.** The owner changes the schema. The server runs as the other user, who cannot change audit events.

```bash
podman exec -i packstation-db psql -h 127.0.0.1 -U postgres <<'SQL'
CREATE ROLE packstation_owner LOGIN PASSWORD 'change-me-too';
CREATE ROLE packstation LOGIN PASSWORD 'change-me';
CREATE DATABASE packstation OWNER packstation_owner;
SQL
```

**2. Write `packstation.yaml`.** The directories must exist.

```yaml
database:
  url: postgres://packstation:change-me@127.0.0.1:5432/packstation
storage:
  quarantine:
    path: /srv/packstation/quarantine
  release:
    path: /srv/packstation/release
auth:
  oidc:
    issuer: http://127.0.0.1:5556/dex
    apiAudiences: [packstation]
    allowHttp: true # only to try it out
```

**3. Create the schema, name the first admins, then start the server.** Run `migrate` again after every update. `init` makes a group of your provider the admins. It works once.

```bash
make build
export PACKSTATION_CONFIG=packstation.yaml
PACKSTATION_DATABASE_MIGRATION_URL=postgres://packstation_owner:change-me-too@127.0.0.1:5432/packstation dist/packstation migrate
dist/packstation init --admin-group research/admins
dist/packstation serve
```

**4. Check it** from another terminal.

```bash
curl -i http://127.0.0.1:8080/readyz   # 204 No Content
```

**5. Sign in** as the test user and ask who you are.

```bash
token=$(curl -s -u cli:cli-secret http://127.0.0.1:5556/dex/token \
  -d grant_type=password -d username=ada@example.org -d password=password \
  --data-urlencode 'scope=openid profile email groups audience:server:client_id:packstation' | jq -r .access_token)
curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/me | jq
```

`/healthz` answers while the process runs. `/readyz` answers `503` when the database or a store cannot be reached, and the log names which one.

## Configuration

`packstation serve --config packstation.yaml`, or set `PACKSTATION_CONFIG`. Environment variables override the file. Use them for passwords and keys.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `listen` | `PACKSTATION_LISTEN` | `127.0.0.1:8080` | address of the API, plain HTTP |
| `log.level` | `PACKSTATION_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.format` | `PACKSTATION_LOG_FORMAT` | `text` | `text` or `json` |
| `database.url` | `PACKSTATION_DATABASE_URL` | | PostgreSQL URL of the user the server runs as |
| `database.migrationUrl` | `PACKSTATION_DATABASE_MIGRATION_URL` | | PostgreSQL URL of the database owner, only for `packstation migrate` |
| `trustedProxies` | `PACKSTATION_TRUSTED_PROXIES` | | addresses or networks of your reverse proxies, such as `10.0.0.5`. Only they may pass on a client address in `X-Forwarded-For` |

A variable that takes a list separates the entries with commas.

### Sign-in

Packstation has no passwords of its own. Every request to the API carries an access token of your provider.

| Setting (`auth.oidc`) | Variable | Default | Description |
|---|---|---|---|
| `issuer` | `PACKSTATION_OIDC_ISSUER` | | URL of the provider, exactly as in its tokens |
| `apiAudiences` | `PACKSTATION_OIDC_API_AUDIENCES` | | a token must be issued for one of these (`aud`) |
| `userIdClaim` | `PACKSTATION_OIDC_USER_ID_CLAIM` | `sub` | the claim that identifies a user and never changes. For Entra ID, use `oid` |
| `groupsClaim` | `PACKSTATION_OIDC_GROUPS_CLAIM` | `groups` | the claim with the user's groups |
| `allowHttp` | `PACKSTATION_OIDC_ALLOW_HTTP` | `false` | `true` permits an `http://` issuer, only for tests |

Set up the provider like this:

- Access tokens are signed JWTs, and their audience names Packstation. Do not use an audience that other applications share.
- Tokens contain the user's groups.
- Tokens are short-lived, for example 10 minutes. A token stays valid until it expires, even after the user is removed at the provider. To lock somebody out at once, use `packstation block-user`.

With Dex, register a client `packstation` and list the applications that may call the API in its `trustedPeers`. They request the scope `audience:server:client_id:packstation`, as in [scripts/dex.yaml](scripts/dex.yaml).

When the provider is down, tokens that are still valid keep working. After a restart of Packstation, requests get `503` until the provider has answered once.

### Roles

Users have no rights until a role is granted to one of their groups or to themselves. A program usually has no groups, so grant the role to its user ID, which `/api/v1/me` shows.

| Role | For |
|---|---|
| `submitter` | uploading files and following their own |
| `releaser` | seeing all files, and releasing, rejecting and revoking those of others |
| `auditor` | reading audit events |
| `security_officer` | managing the compliance form |
| `admin` | all of the above, and managing grants, the policy and components. Not releasing their own files |
| `self_release` | releasing their own files, in addition to `releaser` |

Admins grant roles through the API. These commands do the same on the host, for example when nobody can sign in as an admin. They need the settings of the server and are recorded as audit events.

```bash
packstation grant --role auditor --group audit-team
packstation grant --role admin --user usr_7Qk2mX9aLr4T --for 2h
packstation block-user ada@example.org   # user ID, user ID claim or email
packstation unblock-user ada@example.org
```

### Storage

Files that are not released are in `storage.quarantine`, released copies are in `storage.release`. Each one is a directory or an S3 bucket, and they must be separate.

| Setting | Variable | Description |
|---|---|---|
| `path` | `PACKSTATION_QUARANTINE_PATH` | absolute path of an existing directory on a local disk |
| `s3.endpoint` | `PACKSTATION_QUARANTINE_S3_ENDPOINT` | URL of the server, such as `https://s3.example.org` |
| `s3.region` | `PACKSTATION_QUARANTINE_S3_REGION` | default `us-east-1` |
| `s3.bucket` | `PACKSTATION_QUARANTINE_S3_BUCKET` | an existing bucket that holds nothing else |
| `s3.accessKey` | `PACKSTATION_QUARANTINE_S3_ACCESS_KEY` | |
| `s3.secretKey` | `PACKSTATION_QUARANTINE_S3_SECRET_KEY` | |
| `s3.allowHttp` | `PACKSTATION_QUARANTINE_S3_ALLOW_HTTP` | `true` permits an `http://` endpoint, which sends files unencrypted |

For the release store, the variables start with `PACKSTATION_RELEASE_`.

Turn versioning off in the buckets. With versioning, a deleted file stays in the bucket, so the server refuses to start.

## Audit events

Every change is recorded in the database. `packstation serve` also writes each event to stdout as a line of JSON, and its log to stderr. Send stdout to a system that Packstation's admins cannot change.

After a restart, the export continues where it stopped. After a crash, an event can appear twice, with the same `id`.

## API

[api/openapi.yaml](api/openapi.yaml) describes the API. Sign-in, users, groups, grants and audit events are built so far, the rest answers `404`.

Browse it in Swagger UI and try requests against a mock server with sample data:

```bash
make api-docs   # http://127.0.0.1:8081, needs podman
```

To send a request, choose **Authorize** first and enter any text as the token. The mock server itself is at `http://127.0.0.1:4010`, for example to develop a client. `DOCS_PORT` and `MOCK_PORT` change the ports.

## Develop

```bash
make test    # unit tests with the race detector and coverage
make test-s3 # storage tests against an S3 server in a container, needs podman
make test-db # tests that need PostgreSQL, in a container, needs podman
make test-dex # sign-in with a real provider in a container, needs podman
make lint    # golangci-lint
make image   # container image, built with podman
```
