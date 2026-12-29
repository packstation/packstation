# Deployment

Central Packstation is the server with the web interface and the API. Workers scan the files.

| | Use it for |
|---|---|
| [Kubernetes](#kubernetes) | A cluster, with the Helm charts |
| [Compose](#compose) | One host, or a few |
| [podman kube play](#use-podman-kube-play) | The same as Compose, with Podman only |

## Kubernetes

Install Packstation with the [Helm charts](https://github.com/packstation/charts). You need a cluster and a PostgreSQL database. See [Kubernetes](kubernetes.md) for the requirements. Run the commands in a copy of the repository with the charts.

> [!NOTE]
> There is no published image yet. Until then, [build it yourself](https://github.com/packstation/charts#build-the-image).

1. **Create the namespace and the Secrets** for the database, the key for [local users](sign-in.md#local-users) and the certificate. Create the files `url` and `migration-url` with the [two URLs of the database](https://github.com/packstation/charts#database) after `umask 077`, so that only you can read them:

    ```bash
    kubectl create namespace packstation
    kubectl config set-context --current --namespace packstation
    kubectl create secret generic packstation-database --from-file=url --from-file=migration-url
    umask 077 # only you can read the new files
    openssl rand -base64 32 > local-key
    kubectl create secret generic packstation-local-key --from-file=local-key
    kubectl create secret tls packstation-tls --cert tls.crt --key tls.key
    ```

    Save a copy of `local-key` for your [backup](backup.md#back-up-on-kubernetes), and delete the files afterwards.

2. **Write `values.yaml`.** `config` contains the settings of [packstation.yaml](configuration.md), and `internal.namespaces` the namespaces of your workers:

    ```yaml
    config:
      ui: {publicUrl: "https://packstation.example.org"}
      auth: {local: {enabled: true}}
    secrets: {database: packstation-database, localKey: packstation-local-key}
    tls: {secret: packstation-tls}
    internal: {namespaces: [packstation-worker]}
    ```

3. **Install Packstation** and create the first admin. The last command prints a setup code:

    ```bash
    helm install packstation charts/packstation -f values.yaml
    kubectl rollout status deployment/packstation
    kubectl exec deployment/packstation -- packstation init --admin-user ada
    ```

4. **Add a worker** with the [steps in the charts repository](https://github.com/packstation/charts#add-a-worker).

See [Use it in production](https://github.com/packstation/charts#use-it-in-production) for an Ingress, a load balancer and S3.

## Compose

Run Packstation, its database and a worker on one host with Compose. To run the worker on another host, see [Worker on another host](#worker-on-another-host). With Podman, you can also [use podman kube play](#use-podman-kube-play) instead of Compose.

### Choose a layout

| | One host | Workers on other hosts |
|---|---|---|
| Use it for | Trying it out, small sites | Scanning more files at the same time, or keeping the scanner away from the files and the database |
| Hosts | 1 with 10 GB of memory | 1 with 3 GB of memory, and 1 for each worker. See [Set up ClamAV](workers.md#set-up-clamav) for its memory. |
| Open ports | 443 | 443, and 9443 only for the hosts of the workers |

The container of Central Packstation is called `central`. In the diagrams, names in a fixed-width font are names of containers.

[![One host runs Central Packstation and a worker. Browsers and scripts connect to nginx on port 443, and nginx passes the requests to Central Packstation. Central Packstation connects to the database, the quarantine and the released files, and optionally to an identity provider outside the host. The worker connects to the gate and to clamav. The gate connects to Central Packstation on port 9443 with mutual TLS. The container signatures downloads virus signatures from the ClamAV update server for clamav.](images/one-host.svg)](images/one-host.svg)

### What you need

- Podman or Docker, and Compose v2. Run Podman as a normal user, without root. The files were tested this way with Podman 4.9 and 5.7, with Podman 6.1 and SELinux on Fedora 45, and with Docker.
- 10 GB of memory with a worker, or 3 GB without.
- 20 GB of disk space, and more for the files.
- A host name for Packstation, and a certificate for it.

### Start Packstation

1. **Allow port 443 without root.** nginx runs as a normal user in the network of the host:

    ```bash
    echo net.ipv4.ip_unprivileged_port_start=443 | sudo tee /etc/sysctl.d/90-packstation.conf
    sudo sysctl --system
    ```

    Every user of the host can then open ports 443 and higher. If you do not want this, change both ports to `8443` in [your own nginx.conf](#change-the-settings-of-nginx), and redirect port 443 in the firewall. With nftables, in `/etc/nftables.conf`:

    ```text
    table inet packstation {
      chain prerouting {
        type nat hook prerouting priority dstnat;
        tcp dport 443 redirect to :8443
      }
    }
    ```

2. **Copy the directory [deploy](../deploy)** to the host, for example to `/opt/packstation`. Create the directory `site` for your settings next to it:

    ```bash
    cd /opt/packstation
    umask 022 # the containers can read new files
    cp -r deploy/example site
    chmod 700 site/secrets # other users of the host cannot
    cd site
    ```

    Run all further commands in `site`. Do not change files in `deploy`, because an [update](backup.md#update) replaces them.

3. **Set the image** in `.env`. `make image` builds it.

    ```bash
    PACKSTATION_IMAGE=packstation:1.0.0
    ```

    If you use a registry, reference the image by its digest: `registry.example.org/packstation@sha256:...`.

4. **Create the key** for [local users](sign-in.md#local-users):

    ```bash
    openssl rand -base64 32 > secrets/central/local-key
    chmod 644 secrets/central/local-key
    ```

    The user in the container has a different ID than your user, so the files in `secrets` must be world-readable. The permissions of `secrets` protect them on the host.

5. **Add the certificate** as `secrets/tls/tls.crt`, followed by the intermediate certificates, and the private key as `secrets/tls/tls.key`:

    ```bash
    install -m 644 /path/to/fullchain.pem secrets/tls/tls.crt
    install -m 644 /path/to/privkey.pem secrets/tls/tls.key
    ```

    When you renew the certificate, repeat both commands and run `docker compose exec nginx nginx -s reload`.

6. **Set the address** `ui.publicUrl` in `packstation.yaml`. To sign in with an identity provider, add `auth.oidc` there and save the client secret as `secrets/central/oidc-client-secret`. See [Sign-in](sign-in.md) and [Configuration](configuration.md).

7. **Create the first admin:**

    ```bash
    docker compose run --rm central init --admin-user ada
    ```

    This starts the database, creates the tables and the CA for workers, and prints a setup code. With an identity provider, use `--admin-group` and the name of a group instead.

8. **Start Packstation:**

    ```bash
    docker compose up -d
    ```

9. **Start the containers after a reboot.** Docker does this itself. With Podman, turn on its service for your user:

    ```bash
    systemctl --user enable podman-restart.service
    sudo loginctl enable-linger "$USER"
    ```

    It starts all your containers that have the restart policy `always`.

10. **Open the address.** At `/setup`, use the setup code to choose a password and connect an authenticator app.

### Add a worker

1. **Register the worker** at **Administration > Workers** with the scanner `clamav`. Save the join token:

    ```bash
    install -T -m 644 /dev/stdin secrets/worker/join-token
    ```

    Paste the token, press Enter and then Ctrl+D.

2. **Add its file** to `COMPOSE_FILE` in `.env`:

    ```bash
    COMPOSE_FILE=../deploy/compose/compose.central.yaml:../deploy/compose/compose.worker.yaml:compose.yaml
    ```

3. **Start it:**

    ```bash
    docker compose up -d
    ```

4. **Check the log:**

    ```bash
    docker compose logs -f worker
    ```

    It shows `the scanner works` when the new signatures are loaded, usually after one to two minutes. Until then, the worker logs that it cannot reach ClamAV. Without a download, ClamAV starts after 3 minutes with the old signatures of its image, and files wait. See [Closed networks](closed-networks.md).

### Worker on another host

[![Host A runs nginx, Central Packstation, the database, the quarantine and the released files. Hosts B and C each run a worker with its own gate, clamav and signatures. Each gate connects to Central Packstation on host A on port 9443 with mutual TLS. The container signatures on each host connects to the ClamAV update server.](images/worker-hosts.svg)](images/worker-hosts.svg)

1. **Open port 9443** in `site/compose.yaml` on the host of Central Packstation. Use an address that only the other host can reach. Then run `docker compose up -d` again.

    ```yaml
    services:
      central:
        ports: ["10.0.0.5:9443:9443"]
    ```

2. Copy `deploy` to the other host, and create `site` there as in [step 2](#start-packstation). Run the next commands on that host.
3. Make the image available on that host: use a registry, or copy it with `docker save` and `docker load`.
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

### More workers

Add workers to scan more files at the same time. Each one is registered on its own and has its own ClamAV. Repeat the steps for a [worker on another host](#worker-on-another-host).

For another worker on the same host, use a second copy of `deploy` and `site` in another directory. Give it its own project name in its `.env`:

```bash
COMPOSE_PROJECT_NAME=packstation-worker-2
```

If Central Packstation is on this host too, and Podman 5 runs as a normal user, set `PACKSTATION_CENTRAL_URL=https://host.containers.internal:9443`: a container cannot reach the address of its own host there.

When a worker stops, the others take over its scans. To let one worker scan more files instead, see [Files at the same time](workers.md#files-at-the-same-time).

> [!NOTE]
> Central Packstation doesn't support multiple replicas yet, so run only one. Rate limits and session refresh still rely on in-memory state. Replica support is planned.

## Use podman kube play

The files in [deploy/kube](../deploy/kube) start the same containers with `podman kube play`, without Compose. They were tested without root with Podman 4.9 and 5.7, and with Podman 6.1 and SELinux on Fedora 45. The settings are the same as for Compose, in `site`.

1. **Prepare the host** with steps 1 to 6 of [Start Packstation](#start-packstation).

2. **Create the first admin.** Run this and the next commands in `site`:

    ```bash
    ../deploy/kube/play.sh run init --admin-user ada
    ```

3. **Start Packstation:**

    ```bash
    ../deploy/kube/play.sh central
    ```

4. **Add a worker.** Register it with step 1 of [Add a worker](#add-a-worker). Then start it and check its log:

    ```bash
    ../deploy/kube/play.sh worker
    podman logs -f packstation-worker-packstation
    ```

5. **Start the containers after a reboot** with step 9 of [Start Packstation](#start-packstation).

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

`play.sh central` starts the database, `central` and nginx again, also when nothing has changed. This stops running uploads and downloads. `play.sh down` removes the containers and keeps the volumes.

To change something else, copy the file from `deploy/kube` to `site/kube`, for example `site/kube/worker.yaml`. `play.sh` then uses your copy and prints its name. An update does not change it, so compare it with the new file each time.

For a second instance on the same host, set another `PACKSTATION_NAME` in its `.env`. Otherwise it replaces the containers of the first one.

Podman 4 ignores the limits for the number of processes in these files, and allows 2048 for each container.

The two ways have different volumes. To change from one to the other, make a [backup](backup.md#backup) and [restore](backup.md#restore) it.

> [!WARNING]
> Do not start the files with `podman kube play` yourself. `play.sh` gives each pod its networks. With another network, ClamAV could reach the internet.

## Limits for requests

Each user can run 10 requests at the same time, not counting uploads and downloads. All tokens of a service account share this limit. Further requests wait up to 5 seconds and then get `429` with `Retry-After`.

A client has 60 seconds to receive a response, not counting downloads. Then the connection is closed.

Packstation does not limit the number of requests per minute. nginx does it, with [deploy/nginx.conf](../deploy/nginx.conf):

| Limit for one address | Value | Above it |
|---|---|---|
| Requests | 100 per second, and 500 more at once | `429` |
| Requests at the same time, including uploads and downloads | 300 | `429` |

This is enough for an office with a few hundred users behind one address. Increase the values if many build servers share an address. For IPv6, the limits are for a `/64` network. They do not stop a flood from many addresses. For that, you need your provider or a firewall.

### Change the settings of nginx

1. Copy the file, and change your copy:

    ```bash
    cp ../deploy/nginx.conf nginx.conf
    ```

2. With Compose, mount it in `compose.yaml`. `podman kube play` uses it automatically.

    ```yaml
    services:
      nginx:
        volumes: ["../../site/nginx.conf:/etc/nginx/conf.d/default.conf:ro,z"]
    ```

After an update, compare your copy with the new file.

### Use your own reverse proxy

Put your proxy in front of nginx, and tell nginx its address in the `server` block of [your nginx.conf](#change-the-settings-of-nginx). Otherwise all users share one limit:

```nginx
set_real_ip_from 10.0.0.7;
real_ip_header   X-Forwarded-For;
```

Make sure that your proxy passes uploads and downloads on without storing them first, and has no time limit for a whole request. It must replace `X-Forwarded-For`, or add the address of the client at its end.

> [!WARNING]
> Check the IP address in a new [audit event](audit-events.md) from another computer. If all users have the same address, failed sign-ins of one user block the others. This happens with Podman without root when a container publishes a port: every client appears with the address of the container.

## Networks

With Compose and `podman kube play`. For Kubernetes, see [What runs where](kubernetes.md#what-runs-where).

| Container | Reaches |
|---|---|
| `nginx` | Everything that the host reaches, because it uses the network of the host |
| `central` | The internet, for your identity provider, and the worker |
| `worker` | ClamAV and `gate` |
| `gate` | `central`. It passes the connection of the worker on. On a host of its own, it could also reach the internet. |
| `clamav` | The worker |
| `signatures` | The internet, to download signatures |
| `database`, `migrate` | No network |

nginx reaches `central` over a Unix socket. Only nginx can use this socket, so `central` trusts the client address that nginx sends.

`central` and `migrate` reach the database over another socket. PostgreSQL checks the user of the operating system, so there is no password. Only `migrate` can log in as the owner of the tables. `central` cannot change audit events.

All containers run without root and capabilities, and their file systems are read-only.

For a mirror or a proxy, see [Closed networks](closed-networks.md).

## Before production

- [ ] `ui.publicUrl` has the right host name, and the certificate is valid for it.
- [ ] Audit events show the IP addresses of the users.
- [ ] Only port 443 is open to users. Port 9443 is closed, or only open to the hosts of your workers.
- [ ] The directory `site/secrets` has mode `0700`, and is in no Git repository.
- [ ] The first admin has signed in, and a second admin exists.
- [ ] A test upload has the result `CLEAN`, and the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) is rejected.
- [ ] [Audit events](audit-events.md) are exported to another system.
- [ ] You get an alert when files are waiting or a worker is down. See [Monitoring](monitoring.md).
- [ ] The [upload limits](configuration.md#uploads) fit your disk.
- [ ] You have [restored a backup](backup.md#restore) once.

If you use a database or an S3 server on another host, also check that `sslmode` is `verify-full` and that `allowHttp` is not set.

<a id="backup"></a><a id="restore"></a><a id="move-the-database"></a><a id="update"></a>

## Backup and update

See [Backup and update](backup.md) to back up, restore, move and update Packstation.
