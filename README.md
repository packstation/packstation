# Packstation

Packstation is a secure file gateway. It keeps uploaded files in quarantine, scans them, and lets people download them only after they are released.

> [!WARNING]
> Packstation is in early development and does not accept files yet. You can start the server, sign in, and manage roles.

## How it works

1. Someone uploads a file. Packstation puts it in quarantine, where nobody can download it.
2. Scanners inspect the file.
3. Your policy decides whether the file is rejected, released, or waits for a person.
4. A released file can be downloaded by the people and groups it was released to, and by nobody else.

Every step is recorded in an audit trail.

## Documentation

- [Getting started](docs/getting-started.md): start the server on your machine.
- [Configuration](docs/configuration.md): all settings.
- [Sign-in](docs/sign-in.md): connect your identity provider.
- [Roles](docs/roles.md): decide who may do what.
- [Audit events](docs/audit-events.md): send the audit trail to another system.
- [API](docs/api.md): browse the API and try requests against a mock server.
- [Development](docs/development.md): build, test and lint.
