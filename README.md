# Packstation

A secure file gateway: files are quarantined, inspected, and approved before anyone can download them.

Packstation is in early development. It does not accept files yet.

## Run it

You need the Go version in [go.mod](go.mod) and PostgreSQL. To try it out, start PostgreSQL in a container:

```bash
podman run -d --name packstation-db -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=postgres docker.io/library/postgres:17-alpine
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
```

**3. Create the schema, then start the server.** Run `migrate` again after every update.

```bash
make build
export PACKSTATION_CONFIG=packstation.yaml
PACKSTATION_DATABASE_MIGRATION_URL=postgres://packstation_owner:change-me-too@127.0.0.1:5432/packstation dist/packstation migrate
dist/packstation serve
```

**4. Check it** from another terminal.

```bash
curl -i http://127.0.0.1:8080/readyz   # 204 No Content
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

[api/openapi.yaml](api/openapi.yaml) describes the API. Only `/healthz` and `/readyz` are built so far.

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
make lint    # golangci-lint
make image   # container image, built with podman
```
