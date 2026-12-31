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

Read it at [packstation.github.io/packstation](https://packstation.github.io/packstation/):

- [Getting started](https://packstation.github.io/packstation/getting-started): try Packstation on your computer.
- [Deployment](https://packstation.github.io/packstation/deployment): run Packstation on [Kubernetes](https://packstation.github.io/packstation/kubernetes), or on a server with [Compose](https://packstation.github.io/packstation/compose).
- [Configuration](https://packstation.github.io/packstation/configuration): all settings.
- [Sign-in](https://packstation.github.io/packstation/sign-in): connect your identity provider or LDAP directory, or create local users.
- [Roles](https://packstation.github.io/packstation/roles): roles and how to grant them.
- [Uploads](https://packstation.github.io/packstation/uploads): upload files in the browser or with the API.
- [Policy](https://packstation.github.io/packstation/policy): decide which files are released, rejected or need an approval.
- [Parcel Form](https://packstation.github.io/packstation/forms): ask questions about each upload and each release.
- [My Parcels](https://packstation.github.io/packstation/my-parcels): download files, and track and withdraw uploads.
- [Downloads](https://packstation.github.io/packstation/downloads): check a download, and download with the API.
- [Shipments](https://packstation.github.io/packstation/shipments): find the files that wait for a decision.
- [Workers](https://packstation.github.io/packstation/workers): scan files with ClamAV.
- [Audit events](https://packstation.github.io/packstation/audit-events): search and export events.
- [Monitoring](https://packstation.github.io/packstation/monitoring): metrics for Prometheus, and alerts.
- [Debugging](https://packstation.github.io/packstation/debugging): open a shell next to a container.
- [Trust model](https://packstation.github.io/packstation/trust): what each part and each role can do.
- [Security](https://packstation.github.io/packstation/security): report a vulnerability, and check a release.
- [Commands](https://packstation.github.io/packstation/commands): all commands of `packstation`, and how to run them.
- [Known limitations](https://packstation.github.io/packstation/limitations)
- [API](https://packstation.github.io/packstation/api): Swagger UI and a mock server.
- [Architecture](docs/architecture.md): the services, and the way of a file.
- [Development](docs/development.md): build and test, where the code is, and how to change it.

## License

Packstation is licensed under the [Apache License 2.0](LICENSE).

Packstation is not affiliated with DHL or Deutsche Post.
