# Closed networks

Run Packstation without direct access to the internet, with Compose or `podman kube play`. Central Packstation and the workers do not need it. Only these parts connect to other servers:

| Part | Connects to | HTTP proxy |
|---|---|---|
| Podman or Docker | A registry with the [images](#images) | A setting of Podman or Docker |
| `signatures` | `database.clamav.net`, port 443, or your mirror | Yes, see [Signatures](#signatures) |
| `central` | Your [identity provider](#sign-in) | Yes |
| `central` | Your [LDAP servers](ldap.md), port 636 or 389, if you use them | No |
| `central` | Your S3 server and PostgreSQL, if you use them | No |
| `gate`, on another host | Central Packstation, port 9443 | No. Allow this connection in your firewall. |

Proxies with NTLM or Kerberos are not supported.

## Images

The files in `deploy` pin each image by its digest. List the images in `site`:

```bash
grep -ohE '(docker|ghcr)\.io/[^ }]+@sha256:[0-9a-f]+' ../deploy/compose/*.yaml | sort -u
```

The image of Packstation is not in this list, because you set it as `PACKSTATION_IMAGE` in `site/.env`. Copy it too, for example `ghcr.io/packstation/packstation:0.1.2`.

If your registry is not a mirror of Docker Hub, copy the images into it. Use the digest without the tag for the source, and `--all`. Without `--all`, the copy has another digest:

```bash
skopeo copy --all \
  docker://docker.io/library/nginx@sha256:... \
  docker://registry.example.org/docker-hub/library/nginx:1.31.11-alpine
```

**With Podman,** use your registry instead of Docker Hub and `ghcr.io`. Add this to `~/.config/containers/registries.conf.d/packstation.conf`:

```toml
[[registry]]
prefix = "docker.io"
location = "registry.example.org/docker-hub"

[[registry]]
prefix = "ghcr.io/packstation"
location = "registry.example.org/ghcr/packstation"
```

This works for Compose and `podman kube play`, and stays the same after an update. If the registry needs a login, run [`podman login`](https://docs.podman.io/en/latest/markdown/podman-login.1.html). If it has a certificate from a private CA, save the CA in [`certs.d`](https://docs.podman.io/en/latest/markdown/podman-login.1.html#cert-dir-path).

**With Docker,** set [`registry-mirrors`](https://docs.docker.com/docker-hub/image-library/mirror/) if your registry is a mirror of Docker Hub. Otherwise change the images in `site/compose.yaml`. Packstation and [scanner-clamav](https://github.com/packstation/scanner-clamav) are not on Docker Hub, so set their images in `site/.env` in both cases. If the registry needs a login, run [`docker login`](https://docs.docker.com/reference/cli/docker/login/). For a private CA, see [the documentation of Docker](https://docs.docker.com/engine/security/certificates/).

```yaml
services:
  database:
    image: registry.example.org/docker-hub/library/postgres@sha256:...
  nginx:
    image: registry.example.org/docker-hub/library/nginx@sha256:...
  clamav:
    image: registry.example.org/docker-hub/clamav/clamav@sha256:...
  signatures:
    image: registry.example.org/docker-hub/clamav/clamav@sha256:...
```

```bash
PACKSTATION_IMAGE=registry.example.org/ghcr/packstation/packstation@sha256:...
SCANNER_CLAMAV_IMAGE=registry.example.org/ghcr/packstation/scanner-clamav@sha256:...
```

Name only the services that run on this host. After each [update](update.md), compare the digests with the ones in `deploy/compose`. Otherwise you keep the old versions.

## Signatures

ClamAV needs new signatures every day. Use a mirror, a proxy, or both. With both, the connection to the mirror uses the proxy.

**Mirror:** a web server with the current `main.cvd`, `daily.cvd` and `bytecode.cvd`. Update it at least once a day, for example with [cvdupdate](https://github.com/Cisco-Talos/cvdupdate). Set its address in `site/.env`:

```bash
CLAMAV_MIRROR=https://mirror.example.org/clamav
```

**Proxy:** save its URL in `site/secrets/updates/proxy`. Write special characters in the password as in a URL, for example `%23` for `#`:

```bash
install -T -m 644 /dev/stdin secrets/updates/proxy
```

Paste the URL, for example `http://user:password@proxy.example.org:3128`, press Enter and then Ctrl+D. `podman kube play` uses the file automatically. With Compose, also set its path in `site/compose.yaml`:

```yaml
services:
  signatures:
    environment: {HTTPS_PROXY_FILE: /etc/packstation/secrets/proxy}
```

**Private CA:** if the mirror or the proxy has a certificate from a private CA, or if the proxy decrypts HTTPS, save the certificate of the CA as a PEM file in `site/ca`.

Then start the worker again with `docker compose up -d --force-recreate signatures` or `play.sh worker`, and check the log:

```bash
docker compose logs signatures
```

With `podman kube play`, use `podman logs packstation-signatures-freshclam`. After `the download failed`, it tries again every 5 minutes.

### If the signatures are older than 48 hours

The default policy accepts only signatures of the last 48 hours. While they are older, files wait for their scan. If your mirror gets its files later, increase `maxSignatureAge` in the [policy](policy.md). For a mirror that is updated once a week, use more than 7 days, for example `8d`. ClamAV then also takes 3 minutes longer to start.

> [!WARNING]
> ClamAV then does not find viruses that became known in the last week. Files with such a virus can be `CLEAN`.

To get an alert before files wait, monitor [`packstation_signature_age_seconds`](monitoring.md). A mirror that is no longer updated causes no error.

## Sign-in

If Central Packstation can reach the identity provider only through a proxy, save the URL of the proxy in `site/secrets/central/proxy`, in the same way. `podman kube play` uses the file automatically. With Compose, also add this to `site/compose.yaml`:

```yaml
services:
  central:
    environment: {HTTPS_PROXY_FILE: /etc/packstation/secrets/proxy}
```

See [HTTP proxy](configuration.md#http-proxy) for exceptions and [Trust a private CA](reverse-proxy.md#trust-a-private-ca) for the certificate of the identity provider.
