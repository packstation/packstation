# Security

## Report a vulnerability

Report it privately through [GitHub](https://github.com/packstation/packstation/security/advisories/new), not in an issue. Describe how to reproduce it, and leave out real files, passwords and tokens.

Only the latest release gets security fixes.

## Check a release

Every image and archive of a release has an attestation: a signed record of the commit and the workflow that built it. To check one, you need the [GitHub CLI](https://cli.github.com). Replace `0.1.1` with your version.

The image:

```bash
gh attestation verify oci://ghcr.io/packstation/packstation:0.1.1 --repo packstation/packstation \
  --signer-workflow packstation/packstation/.github/workflows/release.yml
```

An archive:

```bash
gh attestation verify packstation_0.1.1_linux_amd64.tar.gz --repo packstation/packstation \
  --signer-workflow packstation/packstation/.github/workflows/release.yml
```

A tag can be moved to another image. To run exactly the image that you checked, use its digest in `PACKSTATION_IMAGE`: `ghcr.io/packstation/packstation@sha256:...`. The first command shows the digest.

## Licenses

Packstation is licensed under the Apache License 2.0. The licenses of everything it contains are in `licenses/` in an archive, and in `/licenses` in the image.
