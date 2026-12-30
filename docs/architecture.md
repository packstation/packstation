# Architecture

The parts of Packstation, where their code is, and how to change one of them. For the commands, see [Development](development.md). To run Packstation, see [Deployment](deployment.md).

Packstation is one Go program. The same binary and the same image run as Central, as a worker or as a gate, depending on the command. A package in `internal` belongs to a task, such as the policy, not to one of the services.

```text
browser or script  --HTTPS-->  Central  -->  database, storage, identity provider or LDAP
worker  --mTLS, through the gate-->  Central
worker  -->  scanner (ClamAV or your own)
```

An arrow starts at the side that opens the connection. The mTLS connection is between the worker and Central, and the gate only forwards it. Central never connects to a worker. For diagrams with containers and networks, see [Kubernetes](kubernetes.md#what-runs-where) and [Compose](compose.md#choose-a-layout).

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

1. **Upload:** Central writes the bytes to quarantine and calculates the SHA-256.
2. **Job:** Central creates one job for each scanner that the policy requires.
3. **Scan:** a worker takes a job, streams the file from Central to its scanner, and returns the result.
4. **Evaluation:** when all results are there, `Evaluate` in [internal/inspection](../internal/inspection/inspection.go) applies the policy: reject, release, or wait for an approval. For an approval, `Release` in [internal/release](../internal/release/release.go) checks the permission of the releaser and the policy again.
5. **Release:** a job in Central copies the file from quarantine to the release store.
6. **Download:** users in the audience get the file from the release store. There is no way to download from quarantine.

The state of the file changes with each step. See [States](files.md#states).

## Start order

1. **PostgreSQL** has to run first.
2. **`packstation migrate`** creates or updates the tables, and ends. It connects as the owner of the database.
3. **`packstation init`** runs once for each installation. It creates the first admin, the default policy and the CA for workers.
4. **`packstation serve`** is Central. It doesn't start without the current schema, or without the CA if the internal port is on.
5. **Gate, scanner and worker** are independent of this order. They can already run before Central, because the worker retries until it reaches Central and its scanner.

On your computer, `make dev` does steps 1 to 4 and adds test users. It starts no worker, so uploaded files wait for a scan. To try a scan, use [Getting started](getting-started.md), which runs the image with a worker and ClamAV.

## Services

### Central

- **Does:** serves the API and the web interface, checks permissions, applies the policy, hands out jobs and copies released files.
- **Talks to:** the database, the storage and the identity provider or LDAP directory. Browsers and API clients connect to one port, workers to another one ([internal port](configuration.md#internal-port)).
- **Keeps:** the CA and the key for local users in `keysDir`. Everything else is in the database and the storage.
- **Code:** [internal/cli/serve.go](../internal/cli/serve.go) starts everything. [internal/server](../internal/server) has the API for users and the one for workers, [internal/ui](../internal/ui) the pages.
- **Run and test:** `make dev` starts it with a database and test users. `make test-db PKG=./internal/server` tests the API.

### Worker

- **Does:** takes jobs from Central, passes the files to its scanner and reports the results. It also tests the scanner, at the start and every hour.
- **Talks to:** Central, usually through a gate, and its scanner. It opens both connections and has no port for others, except for [metrics](monitoring.md) if you turn them on.
- **Keeps:** its certificate and key in `worker.dir`. Files are streamed and never written to disk.
- **Code:** [internal/cli/worker.go](../internal/cli/worker.go) starts it, [internal/worker](../internal/worker) has the loop, [internal/link](../internal/link) the connection to Central. The requests are in [api/internal.yaml](../api/internal.yaml).
- **Run and test:** `go test ./internal/worker ./internal/link` needs no database, no Central and no scanner. To run it against Central, see [Workers](workers.md#start-a-worker).

### Gate

- **Does:** passes the TCP connection of a worker on to Central, and to nothing else. See [Why there is a gate](workers.md#why-there-is-a-gate). It matters most for a worker on another host or in a cluster. On the same host as Central it adds little, and is there so that all setups are the same.
- **Talks to:** Central. The worker connects to it.
- **Keeps:** nothing. It has no key and can't read what it passes on.
- **Code:** [internal/gate](../internal/gate), started by [internal/cli/gate.go](../internal/cli/gate.go).
- **Run and test:** `go test ./internal/gate`. To run it alone, build it with `make build` and start `PACKSTATION_CENTRAL_URL=https://127.0.0.1:9444 dist/packstation gate`. It listens on port 9443 and forwards every connection to port 9444. Any TCP server can stand in for Central there.

### ClamAV

- **Does:** scans the files. It is the default scanner. A second container, `signatures`, downloads new signatures.
- **Talks to:** ClamAV answers the worker on port 3310 and opens no connection. Of the two containers, only `signatures` connects to the internet.
- **Keeps:** the signatures, in a volume that both containers share, and temporary files while it scans.
- **Code:** [internal/clamav](../internal/clamav) is the client in the worker. The settings and our own signatures are in [deploy](../deploy): `clamd.conf`, `packstation.ldb`, `packstation.yar`, `signatures.sh`.
- **Run and test:** `go test ./internal/clamav` uses a simulated ClamAV. `make test-clamav` uses a real ClamAV, and `make test-signatures` tests the downloads.

### Your own scanner

- **Does:** the same as ClamAV, as a small HTTP service in any language. See [Custom scanners](custom-scanners.md).
- **Talks to:** nothing. The worker connects to it.
- **Keeps:** temporary files while it scans.
- **Code:** [internal/httpscanner](../internal/httpscanner) is the client in the worker, and [api/scanner.yaml](../api/scanner.yaml) describes the requests. The base for a service is in [scanner-base](https://github.com/packstation/scanner-base).
- **Run and test:** `go test ./internal/httpscanner`. With Python installed, it also tests a small example scanner. To check a running service, use `test/check.py` in scanner-base.

### Database

- **Does:** stores everything except the files: submissions, jobs, results, releases, users, roles, policy and audit events. It is also the job queue.
- **Talks to:** nothing. Central connects to it as a user with limited rights, `packstation migrate` as the owner.
- **Keeps:** its data directory. See [Backup](backup.md).
- **Code:** [internal/database](../internal/database). The tables are in `migrations`, the rights of Central in `grants.sql`.
- **Run and test:** `make test-db PKG=./internal/database`. Tests that need a database are skipped by `go test` and `make test`.

### Storage

- **Does:** stores the bytes of the files, in two separate stores: `quarantine` and `release`. Each is a directory or an S3 bucket.
- **Talks to:** only Central uses it. Workers get files through Central.
- **Keeps:** one object per file, under a random key without the filename.
- **Code:** [internal/storage](../internal/storage) has the interface, `filesystem` and `s3` in it are the two implementations.
- **Run and test:** `go test ./internal/storage/...`, and `make test-s3` with an S3 server.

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

## Rules

A change must not break these. The last column shows the test that fails, or the code that prevents it.

| Rule | Checked by |
|---|---|
| A file in quarantine can't be downloaded | `TestAFileInQuarantineCannotBeRead` |
| A policy rule releases only files that every required scanner reports as clean. A releaser can release suspicious and incompletely scanned files if the policy allows it, but never malware. | `TestNoPolicyReleasesMalware`, `TestAFileWithoutACleanScanIsNeverReleased`, `TestEveryRequiredScannerHasToAnswer` |
| The state of a file changes only in [workflow](../internal/workflow), and only along the listed steps | `TestOnlyTheListedChanges`. A second place that changes the column `state` is not detected, so review it. |
| A change and its audit event are saved in one transaction | `TestChangeAndEventAreSavedTogether`, `TestMoveIsUndoneWithoutItsEvent` |
| Central can't change or delete audit events | [grants.sql](../internal/database/grants.sql), `TestAuditEventsCannotBeChanged` |
| Central has only the listed rights in the database | `TestRightsOfTheServer`. A new column that Central updates needs a line in `grants.sql`. |
| The API and `api/openapi.yaml` are the same | `TestServerHasTheRoutesOfTheContract`, `TestResponsesMatchTheContract` |
| The worker and Central both check each result, because a crafted file could take over the scanner | In the worker: `TestResults` in [httpscanner](../internal/httpscanner). In Central: `wrongIn` in [internal/server/jobs.go](../internal/server/jobs.go), tested by `TestWrongResults` |

[test/acceptance](../test/acceptance) contains the security rules, tested only through the API. Change a test there only if the rule has changed.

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
