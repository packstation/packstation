# Development

Requires `make` and the Go version in [go.mod](../go.mod). Some targets also need Podman, and `make dev` needs OpenSSL, Python 3 and curl.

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
| `make test-scanner-clamav` | Checks that [scanner-clamav](https://github.com/packstation/scanner-clamav) was tested with the ClamAV image in `deploy`. Needs the internet. | |
| `make e2e` | Tests the container image together with a worker, ClamAV, PostgreSQL, an S3 server and an identity provider. After a failure, the logs are in `dist/e2e`. | yes |
| `make test-compose` | Starts the files in `deploy/compose`, scans files and checks the network access of the containers. To use Docker, add `ENGINE=docker`. | yes |
| `make test-compose-alone` | The same with two separately deployed workers, as on other hosts | yes |
| `make test-trial` | The trial from [Getting started](getting-started.md), started twice | yes |
| `make test-kube` | Starts the files in `deploy/kube` with `podman kube play`, with the same checks and a restore | yes |
| `make test-vm` | Follows the [guide](compose.md) in a virtual machine with Fedora and SELinux, with Compose and with `podman kube play`, and restarts the machine. For one of them, add `MODE=compose` or `MODE=kube`. Needs KVM, QEMU, `jq` and 6 GB of memory. | yes |
| `make test-restore` | Restores a backup of the database as described in [the guide](backup.md#restore), with `podman kube play`. Also needs `jq`. | yes |
| `make test-pages` | Checks every page of the web interface in Chrome with [axe-core](https://github.com/dequelabs/axe-core). Also needs Node.js and Chrome. | yes |
| `make test-release` | Tests the scripts of a release without publishing anything. Also needs Node.js. | |
| `make lint` | Runs golangci-lint | |
| `make image` | Builds the container image, and the one of scanner-clamav if it is missing. To build that one from a directory, set `SCANNER_CLAMAV_DIR`. | yes |
| `make docs` | Builds the documentation site from `docs`, and fails on a broken link. Needs Node.js 22.12 or newer. | |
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

3. **Sign in with a browser** at <https://localhost:8080/sign-in>, for example as `ada@example.org`. The password is `password`. The browser warns about the certificate, because it was created on your computer.

To try [local users](sign-in.md#local-users), create one with the token of `ada`, and set up the account at <https://localhost:8080/setup>. Local users are enabled.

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

## Rules

A change must not break these. The last column shows the test that fails, or the code that prevents it.

| Rule | Checked by |
|---|---|
| A file in quarantine can't be downloaded | [`TestAFileInQuarantineCannotBeRead`](../test/acceptance/content_test.go) |
| A policy rule releases only files that every required scanner reports as clean. A releaser can release suspicious and incompletely scanned files if the policy allows it, but never malware. | [`TestNoPolicyReleasesMalware`](../test/acceptance/release_test.go), [`TestAFileWithoutACleanScanIsNeverReleased`](../test/acceptance/release_test.go), [`TestEveryRequiredScannerHasToAnswer`](../internal/inspection/inspection_test.go) |
| The state of a file changes only in [workflow](../internal/workflow), and only along the listed steps | [`TestOnlyTheListedChanges`](../internal/workflow/workflow_test.go). A second place that changes the column `state` is not detected, so review it. |
| A change and its audit event are saved in one transaction | [`TestChangeAndEventAreSavedTogether`](../internal/audit/audit_test.go), [`TestMoveIsUndoneWithoutItsEvent`](../internal/workflow/workflow_test.go) |
| Central can't change or delete audit events | [grants.sql](../internal/database/grants.sql), [`TestAuditEventsCannotBeChanged`](../internal/database/database_test.go) |
| Central has only the listed rights in the database | [`TestRightsOfTheServer`](../internal/database/database_test.go). A new column that Central updates needs a line in `grants.sql`. |
| The API and `api/openapi.yaml` are the same | [`TestServerHasTheRoutesOfTheContract`](../internal/server/contract_test.go), [`TestResponsesMatchTheContract`](../internal/server/contract_test.go) |
| The worker and Central both check each result, because a crafted file could take over the scanner | In the worker: [`TestResults`](../internal/httpscanner/httpscanner_test.go). In Central: `wrongIn` in [internal/server/jobs.go](../internal/server/jobs.go), tested by [`TestWrongResults`](../internal/server/jobs_test.go) |

## Acceptance tests

The tests in [test/acceptance](../test/acceptance) check the security rules of Packstation through the API, for example that a file cannot be downloaded before it is released.

`make test-db` runs them. If an endpoint is missing, `go test` skips the tests that need it. `make test-db` sets `PACKSTATION_ACCEPTANCE=all`, so there they fail.

Change a test only if the rule has changed.
