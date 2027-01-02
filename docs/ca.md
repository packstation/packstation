# CA for workers

Packstation creates its own CA for the connections to its [workers](workers.md). You can renew it, or let your company sign it. In both cases, Packstation keeps the key, so workers don't have to join again.

The CA is only for workers. For the certificate that browsers see, see [TLS](configuration.md#tls).

## Run the commands

Run the commands on this page while Packstation is running. Replace `ca renew` with the command from the step:

| | Command |
|---|---|
| Compose | `docker compose exec -T central packstation ca renew` |
| `podman kube play` | `podman exec -i packstation-central-packstation packstation ca renew` |
| Kubernetes | `kubectl exec -i deployment/packstation -- packstation ca renew` |

To restart Packstation afterwards:

| | Command |
|---|---|
| Compose | `docker compose restart central` |
| `podman kube play` | `../deploy/kube/play.sh central` |
| Kubernetes | `kubectl rollout restart deployment/packstation` |

A restart interrupts uploads and downloads that take longer than 30 seconds.

## Renew the CA

By default, the CA is valid for 10 years. You can change this with [`internal.caLifetime`](configuration.md#internal-port), which Packstation uses when it creates or renews the CA.

Packstation logs a warning once a day when less than 90 days are left. With a lifetime of less than 90 days (`2160h`), it does so from the first day. You can also set up an [alert](monitoring.md#alerts).

1. **Update all workers of 0.1.** They ignore the new certificate of the CA, and stop when the one that they joined with ends. A worker logs its version at the start, in the line `worker started`.
2. **Renew the CA** with `packstation ca renew`. The command prints the new end.
3. **Restart Packstation.** Until then, it uses the old certificate.
4. **Check the new end.** It is in the log line `listening for workers` as `ca_expires`, and under **Administration > Statistics** in the row **Internal CA**.
5. **Back up `ca.pem`** again.
6. **Create new join tokens** for workers that have not joined yet. The old tokens no longer work.

Workers receive the new certificate of the CA with the next renewal of their own, within 20 days. Near the end of the old CA, they renew every hour.

**If the CA has already expired,** the certificates of all workers have expired too. Renew the CA, and create a [new join token](workers.md#replace-a-join-token) for every worker. The command prints their names.

> [!WARNING]
> Don't renew the CA if `ca.pem` was stolen, because the key stays the same. [Replace the CA](after-a-compromise.md#replace-the-ca) instead.

## Let your company sign the CA

Your PKI signs the CA of Packstation as an intermediate CA. It has to support ML-DSA-65 keys. The root can have another kind of key: this was tested with OpenSSL 3.5 and RSA, ECDSA and ML-DSA roots.

1. **Update all workers of 0.1,** see [Renew the CA](#renew-the-ca).
2. **Create the request.** You can repeat this, because it changes nothing:

    ```bash
    docker compose exec -T central packstation ca request > packstation.csr
    ```

3. **Sign the request** with these limits. They are in the request, but many PKIs ignore them there and use a template:

    | Extension | Value |
    |---|---|
    | Basic constraints, critical | CA, path length 0 |
    | Key usage, critical | Certificate signing |
    | Extended key usage | Client and server authentication |
    | Name constraints, critical | Only the DNS name `packstation-central`, no IP addresses |

    Keep the name from the request: `Packstation internal CA`, without your organization. The certificate has to be valid for at least 60 days.

    With OpenSSL, for example:

    ```bash
    openssl x509 -req -in packstation.csr -CA root.crt -CAkey root.key -days 1095 -copy_extensions copy -out packstation.crt
    ```

4. **Import the certificate.** The file can also contain the root and other intermediate certificates:

    ```bash
    docker compose exec -T central packstation ca import - < packstation.crt
    ```

    Packstation tests the certificate first. If workers could not use it, the command fails with the reason and changes nothing.

5. **Restart Packstation, check the new end, back up `ca.pem` and create new join tokens,** as in steps 3 to 6 of [Renew the CA](#renew-the-ca).

Repeat these steps before the certificate ends. For a certificate that is valid for less than 60 days, add `--allow-short` to `ca import`.

> [!WARNING]
> If `ca.pem` is stolen, the thief can create certificates that your company's systems trust. Use the limits above, and don't accept this CA for sign-in on other systems.

- Packstation doesn't check revocation lists. If your company revokes the certificate, [replace the CA](after-a-compromise.md#replace-the-ca).
- Workers trust only the CA of Packstation, not the root of your company.
- To use a CA that Packstation signs again, run `packstation ca renew --discard-signed`.

## If an import fails

| Error | Solution |
|---|---|
| `no certificate in the file is for the key in ca.pem` | The certificate is for another request, or the file contains only the root. Create a new request and have it signed. |
| `the certificate has the name ...` | The PKI changed the name or its encoding. Use the subject of the request unchanged. |
| `the certificate is not for a CA` | The PKI used a template for servers or users. Use one for intermediate CAs. |
| `the certificate does not work for workers` | A limit doesn't fit. Compare the certificate with the table above. |
| `certificate has expired or is not yet valid` | Compare the start and the end of the certificate with the clock of the host. If the certificate starts later, import it then. |
| `ca.pem belongs to the user ...` | You ran the command as another user, for example as root. Run it as the user in the error. |
| `ca.pem: permission denied` | `ca.pem` belongs to another user, for example `root` after a copy from a backup. Change its owner to the user that runs Packstation. In the container, that is `65532`. |
| `the file contains no certificate in PEM or DER` | Convert the file. For PKCS #7 (`.p7b`): `openssl pkcs7 -print_certs -in chain.p7b -out packstation.crt` |
