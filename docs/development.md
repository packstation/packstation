# Development

You need the Go version in [go.mod](../go.mod) and `make`. Some targets also need Podman.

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

The tests in `test/acceptance` hold the rules that Packstation must never break, such as "nobody downloads a file that was not released". They use only the API.

A test is skipped while the part of the API it needs is not built. To see everything that is still missing, make them fail instead:

```bash
PACKSTATION_ACCEPTANCE=all go test ./test/acceptance
```

Change one of these tests only when the rule itself has changed.
