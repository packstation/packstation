# Development

Requires `make` and the Go version in [go.mod](https://github.com/packstation/packstation/blob/v0.1.2/go.mod). Some targets also need Podman, and `make dev` needs OpenSSL, Python 3 and curl.

| Command | What it does | Needs Podman |
|---|---|---|
| `make help` | Lists all commands | |
| `make dev` | Runs Packstation with a new database and three test users. `LDAP=activeDirectory` or `LDAP=other` adds an LDAP directory with the same users. | yes |
| `make token` | Prints an access token for `make dev` | |
| `make check` | Runs the code checks and most tests in parallel | yes |
| `make build` | Builds `dist/packstation` | |
| `make test` | Runs the unit tests with the race detector. With `COVER=1`, it also measures the coverage. | |
| `make test-db` | Runs the tests that need PostgreSQL, in a container. `PART=1/2` runs the first half of them. | yes |
| `make test-db-login` | Tests logins to PostgreSQL with client certificates and over a Unix socket. Also needs OpenSSL. | yes |
| `make test-s3` | Runs the storage tests against an S3 server in a container | yes |
| `make test-dex` | Tests the sign-in with a real identity provider in a container | yes |
| `make test-ldap` | Reads users and groups from Samba (as Active Directory) and OpenLDAP in containers, and signs in with them | yes |
| `make test-scanner-clamav` | Checks that the image of [scanner-clamav](https://github.com/packstation/scanner-clamav) in `deploy` is public, and was tested with the ClamAV image there. Needs the internet. | |
| `make e2e` | Tests the container image together with a worker, ClamAV, PostgreSQL, an S3 server and an identity provider. After a failure, the logs are in `dist/e2e`. | yes |
| `make test-compose` | Starts the files in `deploy/compose`, scans files and checks the network access of the containers. To use Docker, add `ENGINE=docker`. | yes |
| `make test-compose-alone` | The same with two separately deployed workers, as on other hosts | yes |
| `make test-trial` | The trial from [Getting started](getting-started.md), started twice | yes |
| `make test-kube` | Starts the files in `deploy/kube` with `podman kube play`, with the same checks and a restore | yes |
| `make test-vm` | Follows the [guide](compose.md) in a virtual machine with Fedora and SELinux, with Compose and with `podman kube play`, and restarts the machine. For one of them, add `MODE=compose` or `MODE=kube`. Needs KVM, QEMU, `jq` and 6 GB of memory. | yes |
| `make test-restore` | Restores a backup of the database as described in [the guide](backup.md#restore), with `podman kube play`. Also needs `jq`. | yes |
| `make test-old-worker` | Updates Central Packstation from the last release to this source, and checks that workers of the last release still scan, renew their certificate and can join. Also needs `jq` and the internet. | yes |
| `make test-pages` | Checks every page of the web interface in Chrome with [axe-core](https://github.com/dequelabs/axe-core). Also needs Node.js and Chrome. | yes |
| `make test-release` | Tests the scripts of a release without publishing anything. Also needs Node.js. | |
| `make lint` | Runs golangci-lint | |
| `make image` | Builds the container image. With `SCANNER_CLAMAV_DIR=../scanner-clamav`, it also builds scanner-clamav from that directory. The tests with containers then use it, for example `make test-compose SCANNER_CLAMAV_DIR=../scanner-clamav`. | yes |
| `make docs` | Builds the documentation site, and fails on a broken link. Needs Node.js 22.12 or newer. | |
| `make docs-serve` | Shows the documentation site and reloads it after every change | |

## Run a local instance

1. **Start it.** If port 8080 is in use, add `PORT=8090`.

    ```bash
    make dev
    ```

2. **Send a request** as one of the test users: `ada` (admin), `rob` (releaser) or `uma` (submitter).

    ```bash
    curl --cacert dist/dev/tls.crt -H "Authorization: Bearer $(make -s token WHO=uma)" https://localhost:8080/api/v1/me
    ```

3. **Sign in with a browser** at <https://localhost:8080/sign-in>, for example as `ada@example.org`. The password is `password`. The browser shows a warning, because the certificate is self-signed.

To try [local users](local-users.md), create one with the token of `ada`, and set up the account at <https://localhost:8080/setup>. Local users are enabled.

Press Ctrl+C to stop it. The next start begins with an empty database.

## Run a cluster

To test Central Packstation and a worker in Kubernetes, with Keycloak and S3 storage, start a [kind](https://kind.sigs.k8s.io) cluster. It needs about 5 GB of free memory.

```bash
contrib/kind/up.sh     # start, or update after a change
contrib/kind/down.sh   # remove everything
```

See [contrib/kind](https://github.com/packstation/packstation/tree/main/contrib/kind) for the users and settings.

## Tests for one package

```bash
make test-db PKG=./internal/access
```

## Code and tests

| Service | Code | Run and test it |
|---|---|---|
| Central | [serve.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/cli/serve.go) starts everything. [server](https://github.com/packstation/packstation/blob/v0.1.2/internal/server) has the API for users and the one for workers, [ui](https://github.com/packstation/packstation/blob/v0.1.2/internal/ui) the pages. | `make dev` starts it with a database and test users. `make test-db PKG=./internal/server` tests the API. |
| Worker | [worker.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/cli/worker.go) starts it. [worker](https://github.com/packstation/packstation/blob/v0.1.2/internal/worker) has the loop, [link](https://github.com/packstation/packstation/blob/v0.1.2/internal/link) the connection to Central. The requests are in [api/internal.yaml](https://github.com/packstation/packstation/blob/v0.1.2/api/internal.yaml). | `go test ./internal/worker ./internal/link` needs no database, no Central and no scanner. To run it against Central, see [Workers](workers.md#start-a-worker-without-compose). |
| Gate | [gate](https://github.com/packstation/packstation/blob/v0.1.2/internal/gate), started by [gate.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/cli/gate.go) | `go test ./internal/gate`. See also [Run the gate alone](#run-the-gate-alone). |
| Scanner: ClamAV | [scanner-clamav](https://github.com/packstation/scanner-clamav) has a repository of its own, with the service, the settings and our own signatures. For the worker, it is a scanner like any other. | Its own tests use a real ClamAV. `make e2e` sends files through all parts. |
| Scanner: your own | [httpscanner](https://github.com/packstation/packstation/blob/v0.1.2/internal/httpscanner) is the client in the worker. [api/scanner.yaml](https://github.com/packstation/packstation/blob/v0.1.2/api/scanner.yaml) describes the requests. The base for a service is in [scanner-base](https://github.com/packstation/scanner-base). | `go test ./internal/httpscanner`. With Python installed, it also tests a small example scanner. To check a running service, use `test/check.py` in scanner-base. |
| Database | [database](https://github.com/packstation/packstation/blob/v0.1.2/internal/database). The tables are in `migrations`: a file that was released never changes, because databases that have it would not get the change. The rights of Central are in `grants.sql`. | `make test-db PKG=./internal/database`. `go test` and `make test` skip tests that need a database. |
| Storage | [storage](https://github.com/packstation/packstation/blob/v0.1.2/internal/storage) has the interface. `filesystem` and `s3` in it are the two implementations. | `go test ./internal/storage/...`, and `make test-s3` with an S3 server |

### Run the gate alone

The gate is the command `packstation gate`. To run it from the source code:

1. **Build Packstation** with `make build`. This creates the program `dist/packstation`.
2. **Start the gate.** It listens on port 9443 and forwards every connection to port 9444. Any TCP server can stand in for Central there.

    ```bash
    export PACKSTATION_CENTRAL_URL=https://127.0.0.1:9444
    ./dist/packstation gate
    ```

## Packages

`go doc ./internal/NAME` prints the description of a package.

| Task | Packages |
|---|---|
| Commands and settings | [cli](https://github.com/packstation/packstation/blob/v0.1.2/internal/cli), [config](https://github.com/packstation/packstation/blob/v0.1.2/internal/config) |
| HTTP API and pages | [server](https://github.com/packstation/packstation/blob/v0.1.2/internal/server), [ui](https://github.com/packstation/packstation/blob/v0.1.2/internal/ui) |
| Sign-in | [auth](https://github.com/packstation/packstation/blob/v0.1.2/internal/auth) (identity provider), [directory](https://github.com/packstation/packstation/blob/v0.1.2/internal/directory) and [signin](https://github.com/packstation/packstation/blob/v0.1.2/internal/signin) (LDAP), [local](https://github.com/packstation/packstation/blob/v0.1.2/internal/local) (local users), [session](https://github.com/packstation/packstation/blob/v0.1.2/internal/session) (browser sessions), [attempts](https://github.com/packstation/packstation/blob/v0.1.2/internal/attempts) (limits for passwords), [lookup](https://github.com/packstation/packstation/blob/v0.1.2/internal/lookup) (keeps LDAP rights up to date) |
| Permissions | [access](https://github.com/packstation/packstation/blob/v0.1.2/internal/access) |
| Way of a file | [submission](https://github.com/packstation/packstation/blob/v0.1.2/internal/submission) (upload), [queue](https://github.com/packstation/packstation/blob/v0.1.2/internal/queue) (jobs), [inspection](https://github.com/packstation/packstation/blob/v0.1.2/internal/inspection) (results, and the decision after them), [policy](https://github.com/packstation/packstation/blob/v0.1.2/internal/policy) (reads and applies the policy document), [release](https://github.com/packstation/packstation/blob/v0.1.2/internal/release) (decision of a releaser, copy and download), [workflow](https://github.com/packstation/packstation/blob/v0.1.2/internal/workflow) (states) |
| Forms | [compliance](https://github.com/packstation/packstation/blob/v0.1.2/internal/compliance), [legible](https://github.com/packstation/packstation/blob/v0.1.2/internal/legible) (rejects invisible text, and shortens text for the log) |
| Workers | [worker](https://github.com/packstation/packstation/blob/v0.1.2/internal/worker), [link](https://github.com/packstation/packstation/blob/v0.1.2/internal/link), [gate](https://github.com/packstation/packstation/blob/v0.1.2/internal/gate), [component](https://github.com/packstation/packstation/blob/v0.1.2/internal/component) (registered workers), [pki](https://github.com/packstation/packstation/blob/v0.1.2/internal/pki) (CA and TLS) |
| Scanners | [scanner](https://github.com/packstation/packstation/blob/v0.1.2/internal/scanner) (results and errors), [httpscanner](https://github.com/packstation/packstation/blob/v0.1.2/internal/httpscanner) (sends files to a scanner) |
| Records | [database](https://github.com/packstation/packstation/blob/v0.1.2/internal/database), [storage](https://github.com/packstation/packstation/blob/v0.1.2/internal/storage), [audit](https://github.com/packstation/packstation/blob/v0.1.2/internal/audit), [restore](https://github.com/packstation/packstation/blob/v0.1.2/internal/restore) (after a backup) |
| Helpers | [id](https://github.com/packstation/packstation/blob/v0.1.2/internal/id), [network](https://github.com/packstation/packstation/blob/v0.1.2/internal/network), [metrics](https://github.com/packstation/packstation/blob/v0.1.2/internal/metrics), [trust](https://github.com/packstation/packstation/blob/v0.1.2/internal/trust) (what to do about an unknown CA), [yamlline](https://github.com/packstation/packstation/blob/v0.1.2/internal/yamlline) (names the line of a mistake) |

## Rules

A change must not break these. The last column shows the test that fails, or the code that prevents it.

| Rule | Checked by |
|---|---|
| A file in quarantine can't be downloaded | [`TestAFileInQuarantineCannotBeRead`](https://github.com/packstation/packstation/blob/v0.1.2/test/acceptance/content_test.go) |
| A policy rule releases only files that every required scanner reports as clean. A releaser can release files that are suspicious, incompletely scanned or not supported if the policy allows it, but never malware. | [`TestNoPolicyReleasesMalware`](https://github.com/packstation/packstation/blob/v0.1.2/test/acceptance/release_test.go), [`TestAFileWithoutACleanScanIsNeverReleased`](https://github.com/packstation/packstation/blob/v0.1.2/test/acceptance/release_test.go), [`TestEveryRequiredScannerHasToAnswer`](https://github.com/packstation/packstation/blob/v0.1.2/internal/inspection/inspection_test.go) |
| The state of a file changes only in [workflow](https://github.com/packstation/packstation/blob/v0.1.2/internal/workflow), and only along the listed steps | [`TestOnlyTheListedChanges`](https://github.com/packstation/packstation/blob/v0.1.2/internal/workflow/workflow_test.go). A second place that changes the column `state` is not detected, so review it. |
| A change and its audit event are saved in one transaction | [`TestChangeAndEventAreSavedTogether`](https://github.com/packstation/packstation/blob/v0.1.2/internal/audit/audit_test.go), [`TestMoveIsUndoneWithoutItsEvent`](https://github.com/packstation/packstation/blob/v0.1.2/internal/workflow/workflow_test.go) |
| Central can't change or delete audit events | [grants.sql](https://github.com/packstation/packstation/blob/v0.1.2/internal/database/grants.sql), [`TestAuditEventsCannotBeChanged`](https://github.com/packstation/packstation/blob/v0.1.2/internal/database/database_test.go) |
| Central has only the listed rights in the database | [`TestRightsOfTheServer`](https://github.com/packstation/packstation/blob/v0.1.2/internal/database/database_test.go). A new column that Central updates needs a line in `grants.sql`. |
| The API and `api/openapi.yaml` are the same | [`TestServerHasTheRoutesOfTheContract`](https://github.com/packstation/packstation/blob/v0.1.2/internal/server/contract_test.go), [`TestResponsesMatchTheContract`](https://github.com/packstation/packstation/blob/v0.1.2/internal/server/contract_test.go) |
| The worker and Central both check each result, because a crafted file could take over the scanner | In the worker: [`TestResults`](https://github.com/packstation/packstation/blob/v0.1.2/internal/httpscanner/httpscanner_test.go). In Central: `wrongIn` in [internal/server/jobs.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/server/jobs.go), tested by [`TestWrongResults`](https://github.com/packstation/packstation/blob/v0.1.2/internal/server/jobs_test.go) |

## Acceptance tests

The tests in [test/acceptance](https://github.com/packstation/packstation/blob/v0.1.2/test/acceptance) check the security rules of Packstation through the API, for example that a file cannot be downloaded before it is released.

`make test-db` runs them. If an endpoint is missing, `go test` skips the tests that need it. `make test-db` sets `PACKSTATION_ACCEPTANCE=all`, so there they fail.

Change a test only if the rule has changed.

## Example: add a field to a scan result

A result passes six places, in this order:

1. **The scanner:** add an optional field to [api/scanner.yaml](https://github.com/packstation/packstation/blob/v0.1.2/api/scanner.yaml), and read and check it in `scan` in [internal/httpscanner](https://github.com/packstation/packstation/blob/v0.1.2/internal/httpscanner/httpscanner.go). For ClamAV, set it in scanner-clamav.
2. **The worker:** add it to `Result` in [internal/scanner](https://github.com/packstation/packstation/blob/v0.1.2/internal/scanner/scanner.go), and to the request in `send` in [internal/worker](https://github.com/packstation/packstation/blob/v0.1.2/internal/worker/worker.go).
3. **Between worker and Central:** add it to [api/internal.yaml](https://github.com/packstation/packstation/blob/v0.1.2/api/internal.yaml), and to `finishJob` and `wrongIn` in [internal/server/jobs.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/server/jobs.go).
4. **The database:** add it to `Report` and to the `INSERT` in [internal/inspection](https://github.com/packstation/packstation/blob/v0.1.2/internal/inspection/inspection.go), and a column to the table `evidence` in a new file in [internal/database/migrations](https://github.com/packstation/packstation/blob/v0.1.2/internal/database/migrations). Don't edit a migration that was part of a release. `grants.sql` needs no change, because Central only inserts into `evidence`.
5. **The API for users:** add it to [internal/inspection/list.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/inspection/list.go) and [api/openapi.yaml](https://github.com/packstation/packstation/blob/v0.1.2/api/openapi.yaml).
6. **The page:** [internal/ui/scans.go](https://github.com/packstation/packstation/blob/v0.1.2/internal/ui/scans.go).

Then run the tests, and update the guides [Workers](clamav.md#results) and [Custom scanners](custom-scanners.md):

```bash
go test ./internal/httpscanner ./internal/worker ./internal/ui
make test-db PKG=./internal/database
make test-db PKG=./internal/inspection
make test-db PKG=./internal/server
```

**Update in this order:** `packstation migrate`, Central, the workers, your own scanners. The worker rejects unknown fields from a scanner, and Central rejects unknown fields from a worker. A gate only forwards bytes, so it can be updated at any time.

## Guides

The [website](https://packstation.github.io/packstation/) shows the guides of the latest release. `docs` has the guides for the next release, which the website shows as "Next". The guides of each minor release are in `website/versioned_docs`.

- **To change a guide,** edit the page in `docs`.
- **To correct a guide of a release,** make the same change in `docs` and in `website/versioned_docs`, in one commit. If the release has a branch, such as `release/0.1`, add the commit there too. Otherwise, the next patch release does not have the correction.
- **Before a release,** set its version in the guides and in `deploy`, because people install from its tag. Check the changes with `git diff`, and commit them as `docs`. For example, if `0.1.1` follows `0.1.0`:

    ```bash
    sed -i '/scanner-clamav/!s/0\.1\.0/0.1.1/g' $(git grep -lF 0.1.0 -- docs deploy ':!docs/development.md')
    ```

- **After a release,** copy its guides to the website, and open a pull request. `v0.1.1` replaces the guides of `v0.1.0`, and `v0.2.0` adds new ones.

    ```bash
    git fetch --tags
    scripts/docs-version.sh v0.1.1
    ```

    The script stops if it would remove a correction, and shows it.
