# HTTPS and reverse proxy

The Compose files start nginx in front of Packstation. You can change its settings, or use your own reverse proxy.

## Limits of nginx

Packstation does not limit the number of requests per minute. nginx does it, with [deploy/nginx.conf](https://github.com/packstation/packstation/blob/v0.1.0/deploy/nginx.conf):

| Limit for one address | Value | Above it |
|---|---|---|
| Requests | 100 per second, and 500 more at once | `429` |
| Requests at the same time, including uploads and downloads | 300 | `429` |

This is enough for an office with a few hundred users behind one address. Increase the values if many build servers share an address. For IPv6, the limits are for a `/64` network. They do not stop a flood from many addresses. For that, you need your provider or a firewall.

nginx gets 1 GB of memory, because the network buffers of running downloads count for its limit. If you have raised the third number of `net.ipv4.tcp_wmem` on the host above 4 MB (`4194304`), increase this limit by the same factor.

## Change the settings of nginx

1. Copy the file, and change your copy:

    ```bash
    install -m 644 ../deploy/nginx.conf nginx.conf
    ```

2. With Compose, mount it in `compose.yaml`. `podman kube play` uses it automatically.

    ```yaml
    services:
      nginx:
        volumes: ["../../site/nginx.conf:/etc/nginx/conf.d/default.conf:ro,z"]
    ```

After an update, compare your copy with the new file.

## Use your own reverse proxy

Put your proxy in front of nginx, and tell nginx its address in the `server` block of [your nginx.conf](#change-the-settings-of-nginx). Otherwise all users share one limit:

```nginx
set_real_ip_from 10.0.0.7;
real_ip_header   X-Forwarded-For;
```

Make sure that your proxy passes uploads and downloads on without storing them first, and has no time limit for a whole request. It must replace `X-Forwarded-For`, or add the address of the client at its end.

> [!WARNING]
> Check the IP address in a new [audit event](audit-events.md) from another computer. If all users have the same address, 100 [failed sign-ins](local-users.md#failed-sign-ins) for any usernames make everybody wait, up to 15 minutes. Browsers in which the user has signed in before, and sign-ins with an identity provider, aren't affected. This happens with Podman without root when a container publishes a port: every client appears with the address of the container.

## HSTS

With `tls.hstsMaxAge`, Packstation sends the header `Strict-Transport-Security`. Browsers then open your host name only over HTTPS. It is off by default, and also works with TLS in a reverse proxy.

1. **Start with a day.** Set `tls.hstsMaxAge` to `24h`, and restart Packstation.
2. **Increase it to a year** with `8760h` if everything works for a few days.

- **It applies to the host name on all ports.** If another service on the same host name only has HTTP, browsers can't open it anymore.
- **Users can't skip a certificate warning anymore.** If your certificate expires, they can't open Packstation until you replace it.
- **Set it in one place only.** If your reverse proxy already sends the header, don't set `tls.hstsMaxAge`.

To turn it off, set `0s`. A browser forgets the old value the next time it opens Packstation, so keep `0s` for as long as the old value was. If you only remove the setting, browsers keep the old value until it expires.

## Trust a private CA

Packstation trusts the public CAs in its image. If your identity provider, LDAP server or S3 server has a certificate from a private CA, for example the CA of your company, add this CA. Otherwise the connection fails with `certificate signed by unknown authority`.

1. **Save the CA certificate** as a PEM file. With Compose and `podman kube play`, use the directory `site/ca`, for example `site/ca/company-ca.crt`. All users need read permission for the file. It is not a secret.
2. **Restart Packstation.** It reads the certificates only at the start, so restart it after every change in the directory.

Without these files, use a separate directory and set the environment variable `SSL_CERT_DIR` to its path.

The public CAs stay trusted, unless you also set `SSL_CERT_FILE`.

For the database, set `sslrootcert` in the [connection URL](database.md#encryption). Workers don't need this setting: they use the [CA of Packstation](configuration.md#internal-port).
