# Packstation

[![Build](https://img.shields.io/github/actions/workflow/status/packstation/packstation/release.yml?branch=main&label=build)](https://github.com/packstation/packstation/actions/workflows/release.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/packstation/packstation)](https://github.com/packstation/packstation/releases/latest)
[![CodeQL](https://github.com/packstation/packstation/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/packstation/packstation/actions/workflows/codeql.yml?query=branch%3Amain)
[![Documentation](https://github.com/packstation/packstation/actions/workflows/docs.yml/badge.svg?branch=main)](https://packstation.github.io/packstation/)
[![Go](https://img.shields.io/github/go-mod/go-version/packstation/packstation)](go.mod)
[![License](https://img.shields.io/github/license/packstation/packstation)](LICENSE)

Packstation is a secure file gateway. Uploaded files are quarantined, scanned, and released by policy or approval before they can be downloaded.

> [!WARNING]
> Packstation is in early development. Sign-in, roles, audit events, uploads to quarantine, scans with ClamAV, releases, downloads and revokes work. The web interface shows My Parcels, Shipments, users, groups, roles, workers and audit events.

## How it works

1. A user uploads a file to quarantine.
2. Scanners inspect the file.
3. The policy rejects it, releases it, or requests an approval.
4. The users and groups it was released to can download it.

Every step is recorded as an audit event.

## Documentation

Read it at [packstation.github.io/packstation](https://packstation.github.io/packstation/), or here:

- [Getting started](docs/getting-started.md): try Packstation on your computer.
- [Deployment](docs/deployment.md): run Packstation on [Kubernetes](docs/kubernetes.md), or on a server with [Compose](docs/compose.md).
- [Configuration](docs/configuration.md): all settings.
- [Sign-in](docs/sign-in.md): connect your identity provider or LDAP directory, or create local users.
- [Roles](docs/roles.md): roles and how to grant them.
- [Uploads](docs/uploads.md): upload files in the browser or with the API.
- [Policy](docs/policy.md): decide which files are released, rejected or need an approval.
- [Parcel Form](docs/forms.md): ask questions about each upload and each release.
- [My Parcels](docs/my-parcels.md): download files, and track and withdraw uploads.
- [Downloads](docs/downloads.md): check a download, and download with the API.
- [Shipments](docs/shipments.md): find the files that wait for a decision.
- [Workers](docs/workers.md): scan files with ClamAV.
- [Audit events](docs/audit-events.md): search and export events.
- [Monitoring](docs/monitoring.md): metrics for Prometheus, and alerts.
- [Debugging](docs/debugging.md): open a shell next to a container.
- [Trust model](docs/trust.md): what each part and each role can do.
- [Security](docs/security.md): report a vulnerability, and check a release.
- [Commands](docs/commands.md): all commands of `packstation`, and how to run them.
- [Known limitations](docs/limitations.md)
- [API](docs/api.md): Swagger UI and a mock server.
- [Architecture](docs/architecture.md): the services, and the way of a file.
- [Development](docs/development.md): build and test, where the code is, and how to change it.

## License

Packstation is licensed under the [Apache License 2.0](LICENSE).

Packstation is not affiliated with DHL or Deutsche Post.
