# Architecture

The parts of Packstation, where their code is, and how to change one of them. For the commands and the [rules](development.md#rules) that a change must not break, see [Development](development.md). To run Packstation, see [Deployment](deployment.md).

Packstation is one Go program. The same binary and the same image run as Central, as a worker or as a gate, depending on the command. A package in `internal` belongs to a task, such as the policy, not to one of the services.

[![Browsers and scripts connect to Central over HTTPS. Central connects to PostgreSQL, the quarantine, the release store, and an identity provider or LDAP directory. The worker connects to Central through the gate, with mutual TLS between the worker and Central, and sends each file to its scanner, which is ClamAV or your own.](images/architecture.svg)](images/architecture.svg)

An arrow starts at the side that opens the connection, so Central never connects to a worker. The gate only forwards the connection of the worker, and can't read it. [Services](#services) describes each part. For diagrams with containers and networks, see [Kubernetes](kubernetes.md#what-runs-where) and [Compose](compose.md#choose-a-layout).

## Terms

| Term | Meaning |
|---|---|
| Submission | One upload: the file with its name, uploader and state |
| Quarantine | The storage for files that are not released |
| Verdict | The result of a scanner: `CLEAN`, `MALICIOUS` (malware), `SUSPICIOUS` (not sure) or `UNKNOWN` (not all of the file was scanned) |
| Evidence | The verdict of one scan with its details, as Central stores it |
| Policy | A YAML document of the admins. It decides what happens to a file after its scans. See [Policy](policy.md). |
| Releaser | A user who can decide about files that wait for an approval. See [Roles](roles.md). |
| Audience | The users and groups that a file is released to |

## The way of a file

[![The user uploads a file to Central. Central stores it in quarantine, calculates its SHA-256 and creates one job for each scanner that the policy requires. The worker takes a job from Central, reads the file from Central, streams it to the scanner, and sends the result to Central. Central applies the policy: reject, release, or wait for an approval by a releaser. For a release, Central copies the file to the release store. Users download it from Central, which reads it from the release store.](images/file-sequence.svg)](images/file-sequence.svg)

The gate between the worker and Central is not shown.

| Step | What happens | State | Code |
|---|---|---|---|
| Upload | Central writes the bytes to quarantine and calculates the SHA-256. Then it creates one job for each scanner that the policy requires. | `RECEIVING`, then `QUARANTINED` | [submission](../internal/submission), [queue](../internal/queue) |
| Scan | A worker takes a job, streams the file from Central to its scanner, and returns the result | `INSPECTING` | [worker](../internal/worker) |
| Policy | When all results are there, `Evaluate` applies the policy: reject, release, or wait for an approval | `EVALUATING`, then `REJECTED`, `RELEASING` or `PENDING_RELEASE` | [inspection.go](../internal/inspection/inspection.go) |
| Approval, if the policy requires one | A releaser decides. For a release, `Release` checks the permission of the releaser and the policy again. | `RELEASING` or `REJECTED` | [release.go](../internal/release/release.go) |
| Release | A job in Central copies the file from quarantine to the release store | `RELEASED` | [copy.go](../internal/release/copy.go) |
| Download | Users in the audience get the file from the release store. There is no way to download from quarantine. | `RELEASED` | [download.go](../internal/release/download.go) |

For the other states, for example after a failed scan, see [States](files.md#states).

## Start order

1. **PostgreSQL** has to run first.
2. **`packstation migrate`** creates or updates the tables, and ends. It connects as the owner of the database.
3. **`packstation init`** runs once for each installation. It creates the first admin, the default policy and the CA for workers.
4. **`packstation serve`** is Central. It doesn't start without the current schema, or without the CA if the internal port is on.
5. **Gate, scanner and worker** are independent of this order. They can already run before Central, because the worker retries until it reaches Central and its scanner.

On your computer, `make dev` does steps 1 to 4 and adds test users. It starts no worker, so uploaded files wait for a scan. To try a scan, use [Getting started](getting-started.md), which runs the image with a worker and ClamAV.

## Services

| Service | Does | Connects to | Keeps |
|---|---|---|---|
| Central | Serves the API and the web interface, checks permissions, applies the policy, hands out jobs and copies released files | Database, storage, and the identity provider or LDAP directory | The CA and the key for local users in `keysDir`. Everything else is in the database and the storage. |
| Worker | Takes jobs from Central, passes the files to its scanner and reports the results. Tests the scanner at the start and every hour. | Central, usually through a gate, and its scanner | Its certificate and key in `worker.dir`. Files are streamed and never written to disk. |
| Gate | Passes the TCP connection of a worker on to Central, and to nothing else | Central | Nothing, not even a key |
| ClamAV | Scans the files. It is the default scanner. | Nothing. A second container, `signatures`, downloads new signatures from the internet. | The signatures, in a volume that both containers share, and temporary files while it scans |
| Your own scanner | The same as ClamAV, as a small HTTP service in any language. See [Custom scanners](custom-scanners.md). | Nothing | Temporary files while it scans |
| Database | Stores everything except the files: submissions, jobs, results, releases, users, roles, policy and audit events. It is also the job queue. | Nothing | Its data directory. See [Backup](backup.md). |
| Storage | Stores the bytes of the files in two separate stores, `quarantine` and `release`. Each is a directory or an S3 bucket. | Nothing | One object per file, under a random key without the filename |

### Ports and access

- **Central** has one port for browsers and API clients, and another one for workers ([internal port](configuration.md#internal-port)).
- **The worker** has no port for others, except for [metrics](monitoring.md) if you turn them on.
- **ClamAV** answers the worker on port 3310.
- **The database** has two users: Central connects with limited rights, `packstation migrate` as the owner.
- **The storage** is only used by Central. Workers get files through Central.
- **The gate** matters most for a worker on another host or in a cluster. On the same host as Central it adds little, and is there so that all setups are the same. See [Why there is a gate](workers.md#why-there-is-a-gate).

### Code and tests

| Service | Code | Run and test it |
|---|---|---|
| Central | [serve.go](../internal/cli/serve.go) starts everything. [server](../internal/server) has the API for users and the one for workers, [ui](../internal/ui) the pages. | `make dev` starts it with a database and test users. `make test-db PKG=./internal/server` tests the API. |
| Worker | [worker.go](../internal/cli/worker.go) starts it. [worker](../internal/worker) has the loop, [link](../internal/link) the connection to Central. The requests are in [api/internal.yaml](../api/internal.yaml). | `go test ./internal/worker ./internal/link` needs no database, no Central and no scanner. To run it against Central, see [Workers](workers.md#start-a-worker). |
| Gate | [gate](../internal/gate), started by [gate.go](../internal/cli/gate.go) | `go test ./internal/gate`. See also [Run the gate alone](#run-the-gate-alone). |
| ClamAV | [clamav](../internal/clamav) is the client in the worker. The settings and our own signatures are in [deploy](../deploy): `clamd.conf`, `packstation.ldb`, `packstation.yar`, `signatures.sh`. | `go test ./internal/clamav` uses a simulated ClamAV, `make test-clamav` a real one. `make test-signatures` tests the downloads. |
| Your own scanner | [httpscanner](../internal/httpscanner) is the client in the worker. [api/scanner.yaml](../api/scanner.yaml) describes the requests. The base for a service is in [scanner-base](https://github.com/packstation/scanner-base). | `go test ./internal/httpscanner`. With Python installed, it also tests a small example scanner. To check a running service, use `test/check.py` in scanner-base. |
| Database | [database](../internal/database). The tables are in `migrations`, the rights of Central in `grants.sql`. | `make test-db PKG=./internal/database`. `go test` and `make test` skip tests that need a database. |
| Storage | [storage](../internal/storage) has the interface. `filesystem` and `s3` in it are the two implementations. | `go test ./internal/storage/...`, and `make test-s3` with an S3 server |

### Run the gate alone

1. **Build it** with `make build`.
2. **Start it.** It listens on port 9443 and forwards every connection to port 9444. Any TCP server can stand in for Central there.

    ```bash
    PACKSTATION_CENTRAL_URL=https://127.0.0.1:9444 dist/packstation gate
    ```

## Packages

`go doc ./internal/NAME` prints the description of a package.

| Task | Packages |
|---|---|
| Commands and settings | [cli](../internal/cli), [config](../internal/config) |
| HTTP API and pages | [server](../internal/server), [ui](../internal/ui) |
| Sign-in | [auth](../internal/auth) (identity provider), [directory](../internal/directory) and [signin](../internal/signin) (LDAP), [local](../internal/local) (local users), [session](../internal/session) (browser sessions), [attempts](../internal/attempts) (limits for passwords), [lookup](../internal/lookup) (keeps LDAP rights up to date) |
| Permissions | [access](../internal/access) |
| Way of a file | [submission](../internal/submission) (upload), [queue](../internal/queue) (jobs), [inspection](../internal/inspection) (results, and the decision after them), [policy](../internal/policy) (reads and applies the policy document), [release](../internal/release) (decision of a releaser, copy and download), [workflow](../internal/workflow) (states) |
| Forms | [compliance](../internal/compliance), [legible](../internal/legible) (rejects invisible text, and shortens text for the log) |
| Workers | [worker](../internal/worker), [link](../internal/link), [gate](../internal/gate), [component](../internal/component) (registered workers), [pki](../internal/pki) (CA and TLS) |
| Scanners | [scanner](../internal/scanner) (what they have in common), [clamav](../internal/clamav), [httpscanner](../internal/httpscanner) |
| Records | [database](../internal/database), [storage](../internal/storage), [audit](../internal/audit), [restore](../internal/restore) (after a backup) |
| Helpers | [id](../internal/id), [network](../internal/network), [metrics](../internal/metrics), [trust](../internal/trust) (what to do about an unknown CA) |

## Example: add a field to a scan result

A result passes six places, in this order:

1. **The scanner:** for your own scanners, add an optional field to [api/scanner.yaml](../api/scanner.yaml), and read and check it in `scan` in [internal/httpscanner](../internal/httpscanner/httpscanner.go). For ClamAV, set it in [internal/clamav](../internal/clamav/clamav.go).
2. **The worker:** add it to `Result` in [internal/scanner](../internal/scanner/scanner.go), and to the request in `send` in [internal/worker](../internal/worker/worker.go).
3. **Between worker and Central:** add it to [api/internal.yaml](../api/internal.yaml), and to `finishJob` and `wrongIn` in [internal/server/jobs.go](../internal/server/jobs.go).
4. **The database:** add it to `Report` and to the `INSERT` in [internal/inspection](../internal/inspection/inspection.go), and a column to the table `evidence` in a new file in [internal/database/migrations](../internal/database/migrations). Don't edit a migration that was part of a release. `grants.sql` needs no change, because Central only inserts into `evidence`.
5. **The API for users:** add it to [internal/inspection/list.go](../internal/inspection/list.go) and [api/openapi.yaml](../api/openapi.yaml).
6. **The page:** [internal/ui/scans.go](../internal/ui/scans.go).

Then run the tests, and update the guides [Workers](workers.md#results) and [Custom scanners](custom-scanners.md):

```bash
go test ./internal/clamav ./internal/httpscanner ./internal/worker ./internal/ui
make test-db PKG=./internal/database
make test-db PKG=./internal/inspection
make test-db PKG=./internal/server
```

**Update in this order:** `packstation migrate`, Central, the workers, your own scanners. The worker rejects unknown fields from a scanner, and Central rejects unknown fields from a worker. A gate only forwards bytes, so it can be updated at any time.
