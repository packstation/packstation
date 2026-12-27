# Packstation

A secure file gateway: files are quarantined, inspected, and approved before anyone can download them.

Packstation is in early development. It does not accept files yet.

## Run it

Requires the Go version in [go.mod](go.mod).

```bash
make build
dist/packstation serve
curl -i http://127.0.0.1:8080/healthz   # 204 No Content
```

## Configuration

`packstation serve --config packstation.yaml`, or set `PACKSTATION_CONFIG`. Environment variables override the file.

| Setting | Variable | Default | Description |
|---|---|---|---|
| `listen` | `PACKSTATION_LISTEN` | `127.0.0.1:8080` | address of the API, plain HTTP |
| `log.level` | `PACKSTATION_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.format` | `PACKSTATION_LOG_FORMAT` | `text` | `text` or `json` |

## API

[api/openapi.yaml](api/openapi.yaml) describes the API. Only `/healthz` is built so far.

Browse it in Swagger UI and try requests against a mock server with sample data:

```bash
make api-docs   # http://127.0.0.1:8081, needs podman
```

To send a request, choose **Authorize** first and enter any text as the token. The mock server itself is at `http://127.0.0.1:4010`, for example to develop a client. `DOCS_PORT` and `MOCK_PORT` change the ports.

## Develop

```bash
make test    # unit tests with the race detector and coverage
make test-s3 # storage tests against an S3 server in a container, needs podman
make lint    # golangci-lint
make image   # container image, built with podman
```
