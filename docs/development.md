# Development

Requires `make` and the Go version in [go.mod](../go.mod). Some targets also need Podman.

| Command | What it does | Needs Podman |
|---|---|---|
| `make build` | Builds `dist/packstation` | |
| `make test` | Runs the unit tests with the race detector and coverage | |
| `make test-db` | Runs the tests that need PostgreSQL, in a container | yes |
| `make test-s3` | Runs the storage tests against an S3 server in a container | yes |
| `make test-dex` | Tests the sign-in with a real identity provider in a container | yes |
| `make lint` | Runs golangci-lint | |
| `make image` | Builds the container image | yes |

## Acceptance tests

The tests in `test/acceptance` check the security rules of Packstation through the API, for example that a file cannot be downloaded before it is released.

Tests for endpoints that are not implemented yet are skipped. To make them fail instead:

```bash
PACKSTATION_ACCEPTANCE=all go test ./test/acceptance
```

Change a test only if the rule has changed.
