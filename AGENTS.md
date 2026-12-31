# Packstation for coding agents

Packstation is a secure file gateway in Go: upload, quarantine, scan, release, download. One binary runs as Central (`serve`), `worker` or `gate`.

**Read first:** [docs/architecture.md](docs/architecture.md). It shows the services and the way of a file. The [packages](docs/development.md#packages), the [rules](docs/development.md#rules) that a change must not break, and [one change from start to end](docs/development.md#example-add-a-field-to-a-scan-result) are in [docs/development.md](docs/development.md). Each package in `internal` starts with a comment about its task.

## Commands

```bash
make build                             # dist/packstation
go test ./internal/worker              # one package
make test-db PKG=./internal/server     # one package that needs PostgreSQL (uses Podman)
make lint
make check                             # code checks and most tests (uses Podman, takes long)
make dev                               # run it on https://localhost:8080
```

`go test` skips tests that need a database, and still passes. Run those with `make test-db`. All commands: [docs/development.md](docs/development.md).

## Changes

- Change the API file in `api` together with the code. Tests compare them. Leave `info.version` at `0.0.0-dev`.
- Update the page in `docs` when the behavior changes. The API descriptions and the guides are for users: short, plain words, and only what is built. Leave `website/versioned_docs` alone: it has the guides of each release, and changes only [to correct one](docs/development.md#guides).
- Never write secrets, tokens or file contents to a log, an error message or Git.
- Don't weaken a test in `test/acceptance` to make a change pass.
- Commits follow Conventional Commits, for example `fix(worker): retry after a timeout`. The type decides the next version.
