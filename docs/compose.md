# Compose

Run Packstation, its database and a worker on one host. With Podman, you can also use [podman kube play](#use-podman-kube-play) instead of Compose. For a cluster, see [Kubernetes](deployment.md#kubernetes).

You need:

- Podman or Docker, with Compose 2.25 or later. `docker compose version` shows the version.
- With Podman, a normal user without root. Compose connects to the Podman socket of this user. To turn it on, run `systemctl --user enable --now podman.socket`.
- 13 GB of memory, and 20 GB of disk space plus the space for the files.
- A host name for Packstation, and a certificate for it.
- The images of Packstation and [scanner-clamav](https://github.com/packstation/scanner-clamav). `make image` builds both, there are no published ones yet.

To run the worker on another host, leave it out here as described in [Add a worker](#add-a-worker), and follow [Worker on another host](#worker-on-another-host). This host then needs 4 GB of memory.

## Start Packstation

1. **Allow port 443 without root.** nginx runs as a normal user in the network of the host. To use another port, see [Port 443](#port-443).

    ```bash
    echo net.ipv4.ip_unprivileged_port_start=443 | sudo tee /etc/sysctl.d/90-packstation.conf
    sudo sysctl --system
    ```

2. **Copy the directory [deploy](../deploy)** to the host, for example as `/opt/packstation/deploy`, and go to `/opt/packstation`. Step 3 creates `site` next to it, see [the two directories](backup.md#update).

3. **Set it up.** The script creates the directory `site` with your settings, the database, the user `admin` and a worker. It ends with the setup code of `admin`. The certificate file contains the certificate, followed by the intermediate certificates:

    ```bash
    deploy/install.sh \
      --host packstation.example.org \
      --certificate /path/to/fullchain.pem \
      --key /path/to/privkey.pem \
      --image packstation:1.0.0
    ```

    If a step fails, the script removes `site` again. Correct the cause, and run the same command again. It never changes an existing `site`. See also [The database already has an admin](#the-database-already-has-an-admin).

4. **Start Packstation.** Do this within an hour, because the worker needs its join token for the first start:

    ```bash
    cd site
    docker compose up -d
    ```

5. **Open `https://<your host name>/setup`.** Use the setup code to choose a password and connect an authenticator app.

6. **Check the worker.** The log shows `the scanner works` when ClamAV has loaded its signatures, usually after one to two minutes:

    ```bash
    docker compose logs -f worker
    ```

    Until then, the worker logs that the scanner is not ready. In the first seconds, it can also log `error: join: EOF` or `connection reset by peer`, because Central Packstation is still starting. Without a download, ClamAV starts after 3 minutes with the old signatures of its image, and files wait. See [Closed networks](closed-networks.md).

7. **Create a second user** in **Administration > Users**, and [assign the role](roles.md#manage-roles-in-the-browser) `releaser`. The first admin can upload files, but another user has to release them. You can also connect an [identity provider](sign-in.md) for this.

8. **With Podman, start the containers after a reboot.** Docker does this itself.

    ```bash
    systemctl --user enable podman-restart.service
    sudo loginctl enable-linger "$USER"
    ```

    This starts all your containers that have the restart policy `always`.

Before other people use it, see [Before production](deployment.md#before-production).

## Settings

Everything that you change is in `site`. Run all commands there. Do not change files in `deploy`, because an [update](backup.md#update) replaces them.

| File | Contains |
|---|---|
| `packstation.yaml` | The [settings of Packstation](configuration.md), for example the address and the [identity provider](sign-in.md) |
| `.env` | The image, and the parts that run on this host |
| `compose.yaml` | Your changes to the Compose files, for example ports and limits |
| `secrets` | The certificate, the join token and the client secret of the identity provider, as `secrets/central/oidc-client-secret` |

After a change, run `docker compose up -d`. If you only changed the content of a file, restart the container that uses it, for example with `docker compose restart central`:

| Changed | Restart |
|---|---|
| `packstation.yaml`, `secrets/central` | `central` |
| `secrets/worker` | `worker` |
| `secrets/scanner-worker` | `scanner-worker`, see [Custom scanners](custom-scanners.md) |
| `secrets/updates` | `signatures` |

- **Image:** if you use a registry, reference the image by its digest: `registry.example.org/packstation@sha256:...`.
- **Secrets:** the user in the container has a different ID than your user, so the files in `secrets` must be world-readable. The permissions of the directory protect them on the host.
- **New certificate:** replace both files in `secrets/tls` with `install -m 644`, and run `docker compose exec nginx nginx -s reload`.
- **HSTS:** in production, set [`tls.hstsMaxAge`](configuration.md#hsts) in `packstation.yaml`, so that browsers only use HTTPS. The nginx in this setup doesn't send the header.
- **Admins from an identity provider:** configure the [provider](sign-in.md), restart `central`, and grant the role to one of its groups with `docker compose run --rm central grant --role admin --group /packstation-admins`. Use the name of the group as in the token. For an [LDAP directory](sign-in.md#connect-the-directory), use `ldap:` and the permanent ID of the group. Then block the user `admin`, or keep it for emergencies.

### The database already has an admin

`deploy/install.sh` cannot use a database that has an admin already. It is from another installation on this host, or the script was stopped after it had created the admin.

- **To keep the data,** do not run the script. Start Packstation with the directory `site` of that installation. If you do not have it anymore, see [Restore](backup.md#restore).
- **To start with an empty database,** remove the volumes, and run the script again.

    > [!WARNING]
    > This deletes all files, users and settings of Packstation on this host.

    ```bash
    docker volume rm $(docker volume ls -q --filter label=com.docker.compose.project=packstation)
    ```

    With `podman kube play`, remove the volumes that `podman volume ls` shows for Packstation. If one of these does not exist, Podman says so and removes the others:

    ```bash
    podman volume rm packstation-{database,database-socket,keys,quarantine,release,web-socket,worker,signatures,scanning}
    ```

    A volume that a container still uses is not removed.

### Port 443

With step 1, every user of the host can open ports 443 and higher. If you do not want this, use port 8443 for nginx, and redirect port 443 to it in the firewall:

1. **Skip step 1, and follow steps 2 and 3.**
2. **Change both ports** from `443` to `8443` in [your own nginx.conf](#change-the-settings-of-nginx). Then go back to the directory above `site`, and continue with step 4.
3. **Redirect port 443.** This doesn't apply to connections from the host itself. With nftables, in `/etc/nftables.conf`:

    ```text
    table inet packstation {
      chain prerouting {
        type nat hook prerouting priority dstnat;
        tcp dport 443 redirect to :8443
      }
    }
    ```

## Choose a layout

| | One host | Workers on other hosts |
|---|---|---|
| Use it for | Trying it out, small sites | Scanning more files at the same time, or keeping the scanner away from the files and the database |
| Hosts | 1 with 13 GB of memory | 1 with 4 GB of memory, and 1 for each worker. See [Set up ClamAV](workers.md#set-up-clamav) for its memory. |
| Open ports | 443 | 443, and 9443 only for the hosts of the workers |

The container of Central Packstation is called `central`. In the diagrams, names in a fixed-width font are names of containers.

[![One host runs Central Packstation and a worker. Browsers and scripts connect to nginx on port 443, and nginx passes the requests to Central Packstation. Central Packstation connects to the database, the quarantine and the released files, and optionally to an identity provider outside the host. The worker connects to the gate and to clamav. The gate connects to Central Packstation on port 9443 with mutual TLS. The container signatures downloads virus signatures from the ClamAV update server for clamav.](images/one-host.svg)](images/one-host.svg)

The files were tested without root with Podman 4.9 and 5.7, with Podman 6.1 and SELinux on Fedora 45, and with Docker.

## Add a worker

To run Central Packstation without a worker on the same host, add `--no-worker` to `deploy/install.sh`.

To add a worker to this host later, [register it](workers.md#register-a-worker) and save its join token. Paste it, press Enter and then Ctrl+D:

```bash
install -T -m 644 /dev/stdin secrets/worker/join-token
```

Then add `../deploy/compose/compose.worker.yaml` to `COMPOSE_FILE` in `.env`, as shown in the comments there, and run `docker compose up -d`.

## Worker on another host

[![Host A runs nginx, Central Packstation, the database, the quarantine and the released files. Hosts B and C each run a worker with its own gate, clamav and signatures. Each gate connects to Central Packstation on host A on port 9443 with mutual TLS. The container signatures on each host connects to the ClamAV update server.](images/worker-hosts.svg)](images/worker-hosts.svg)

1. **Open port 9443** in `site/compose.yaml` on the host of Central Packstation. Use an address that only the other host can reach. Then run `docker compose up -d` again.

    ```yaml
    services:
      central:
        ports: ["10.0.0.5:9443:9443"]
    ```

2. Copy `deploy` to the other host, and create `site` there. Run the next commands on that host:

    ```bash
    umask 022
    cp -r deploy/example site
    chmod 700 site/secrets
    cd site
    ```

3. Make the images of Packstation and scanner-clamav available on that host: use a registry, or copy them with `docker save` and `docker load`. With a registry, also set `SCANNER_CLAMAV_IMAGE` in `.env`.
4. Change `.env`. The URL uses a host name or IP address of Central Packstation. The certificate doesn't need to include it:

    ```bash
    COMPOSE_FILE=../deploy/compose/compose.worker.yaml:compose.yaml
    PACKSTATION_IMAGE=packstation:1.0.0
    PACKSTATION_CENTRAL_URL=https://packstation.internal:9443
    ```

    The container `gate` connects to this address. The worker reaches Central Packstation only through it.

5. [Register the worker](workers.md#register-a-worker), and save its join token:

    ```bash
    install -T -m 644 /dev/stdin secrets/worker/join-token
    ```

    Paste the token, press Enter and then Ctrl+D.
6. Start the worker and check its log:

    ```bash
    docker compose up -d
    docker compose logs -f worker
    ```

## More workers

Add workers to scan more files at the same time. Each one is registered on its own and has its own ClamAV. Repeat the steps for a [worker on another host](#worker-on-another-host).

For another worker on the same host, use a second copy of `deploy` and `site` in another directory. Give it its own project name in its `.env`:

```bash
COMPOSE_PROJECT_NAME=packstation-worker-2
```

If Central Packstation is on this host too, and Podman 5 runs as a normal user, set `PACKSTATION_CENTRAL_URL=https://host.containers.internal:9443`: a container cannot reach the address of its own host there. If you use the address of the host, the worker can't join, and its log shows `connection reset by peer`.

When a worker stops, the others take over its scans. To let one worker scan more files instead, see [Files at the same time](workers.md#files-at-the-same-time).

> [!NOTE]
> Central Packstation doesn't support multiple replicas yet, so run only one. Rate limits and session refresh still rely on in-memory state. Replica support is planned.

## Use podman kube play

The files in [deploy/kube](../deploy/kube) start the same containers with `podman kube play`, without Compose. They were tested without root with Podman 4.9 and 5.7, and with Podman 6.1 and SELinux on Fedora 45. The settings are the same as for Compose, in `site`.

Follow the steps of [Start Packstation](#start-packstation) with these changes:

- **Step 3:** add `--kube-play` to `deploy/install.sh`.
- **Step 4:** start Central Packstation, then the worker:

    ```bash
    cd site
    ../deploy/kube/play.sh central
    ../deploy/kube/play.sh worker
    ```

- **Step 6:** the log of the worker is in `podman logs -f packstation-worker-packstation`.

`compose.yaml` and `COMPOSE_FILE` have no effect here. For the other parts of this guide, use these commands. `play.sh` means `../deploy/kube/play.sh`:

| Compose | `podman kube play` |
|---|---|
| `up -d` | `play.sh central`, `play.sh worker` or both |
| `run --rm central ...` | `play.sh run ...` |
| `down` | `play.sh down` |
| `up -d --wait database` | `play.sh database` |
| `exec -T database ...` | `podman exec -i packstation-database-postgres ...` |
| `exec nginx nginx -s reload` | `podman exec packstation-nginx-nginx nginx -s reload` |
| `ports` in `compose.yaml` | `PLAY_CENTRAL_OPTIONS=--publish 10.0.0.5:9443:9443` in `.env` |
| `COMPOSE_PROJECT_NAME` in `.env` | `PACKSTATION_NAME` in `.env` |

`play.sh central` starts the database, `central` and nginx again, also when nothing has changed. `play.sh down` removes the containers and keeps the volumes. Both first give running uploads and downloads 30 seconds to finish, see [Update](backup.md#update).

To change something else, copy the file from `deploy/kube` to `site/kube`, for example `site/kube/worker.yaml`. `play.sh` then uses your copy and prints its name. An update does not change it, so compare it with the new file each time.

For a second instance on the same host, set another `PACKSTATION_NAME` in its `.env`. Otherwise it replaces the containers of the first one.

Podman 4 ignores the limits for the number of processes in these files, and allows 2048 for each container.

The two ways have different volumes. To change from one to the other, make a [backup](backup.md#backup) and [restore](backup.md#restore) it.

> [!WARNING]
> Do not start the files with `podman kube play` yourself. `play.sh` gives each pod its networks. With another network, ClamAV could reach the internet.

## Limits of nginx

Packstation does not limit the number of requests per minute. nginx does it, with [deploy/nginx.conf](../deploy/nginx.conf):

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
> Check the IP address in a new [audit event](audit-events.md) from another computer. If all users have the same address, failed sign-ins of one user block the others. This happens with Podman without root when a container publishes a port: every client appears with the address of the container.

## Networks

For Kubernetes, see [What runs where](kubernetes.md#what-runs-where).

| Container | Reaches |
|---|---|
| `nginx` | Everything that the host reaches, because it uses the network of the host |
| `central` | The internet, for your identity provider or LDAP directory, and the worker |
| `worker` | ClamAV and `gate` |
| `gate` | `central`. It passes the connection of the worker on, see [Why there is a gate](workers.md#why-there-is-a-gate). On a host of its own, it could also reach the internet. |
| `clamav` | The worker |
| `signatures` | The internet, to download signatures |
| `database`, `migrate` | No network |

Containers that can reach other hosts can also reach open ports of their own host, such as SSH. These are `central`, `signatures`, and `gate` on a host of its own.

nginx reaches `central` over a Unix socket. Only nginx can use this socket, so `central` trusts the client address that nginx sends.

`central` and `migrate` reach the database over another socket. PostgreSQL checks the user of the operating system, so there is no password. Only `migrate` can log in as the owner of the tables. `central` cannot change audit events.

All containers run without root and capabilities, and their file systems are read-only.

For a mirror or a proxy, see [Closed networks](closed-networks.md).

## Next steps

See [Before production](deployment.md#before-production) for a checklist, and [Backup and update](backup.md).
