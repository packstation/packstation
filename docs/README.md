# Packstation

Packstation is a secure file gateway. Uploaded files are quarantined, scanned, and released by policy or approval before they can be downloaded.

> [!WARNING]
> Packstation is in early development.

## How it works

[![An uploaded file goes to quarantine and is scanned there. Then the policy rejects it, releases it, or requires an approval. With an approval, a releaser releases or rejects the file. Released files leave quarantine and can be downloaded. Rejected files stay in quarantine and cannot be downloaded.](images/file-flow.svg)](images/file-flow.svg)

1. A user [uploads a file](uploads.md) to quarantine.
2. [Workers](workers.md) scan the file.
3. The [policy](policy.md) rejects it, releases it, or sends it to [Shipments](release-queue.md) for an approval.
4. The users and groups it was released to can [download it](downloads.md).

Every step is recorded as an [audit event](audit-events.md).

## Where to start

- [Getting started](getting-started.md): try Packstation on your computer.
- [Deployment](deployment.md): run Packstation on Kubernetes, or on a server with Compose.
- [Sign-in](sign-in.md): connect your identity provider, or create local users.
