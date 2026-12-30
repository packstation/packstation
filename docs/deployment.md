# Deployment

Central Packstation is the server with the web interface and the API. Workers scan the files.

| | Use it for |
|---|---|
| [Kubernetes](#kubernetes) | A cluster, with the Helm charts |
| [Compose](compose.md) | One host, or a few |
| [podman kube play](compose.md#use-podman-kube-play) | The same as Compose, with Podman only |

To try Packstation on your computer first, see [Getting started](getting-started.md).

## Kubernetes

Install Packstation with the [Helm charts](https://github.com/packstation/charts). You need a cluster and a PostgreSQL database. See [Kubernetes](kubernetes.md) for the requirements. Run the commands in a copy of the repository with the charts.

> [!NOTE]
> There is no published image yet. Until then, [build it yourself](https://github.com/packstation/charts#build-the-image).

1. **Create the namespace and the Secrets** for the database and the certificate. First create the files `url` and `migration-url` with the [two URLs of the database](https://github.com/packstation/charts#database). Run `umask 077` before, so that only you can read them, and delete them afterwards.

    ```bash
    kubectl create namespace packstation
    kubectl config set-context --current --namespace packstation
    kubectl create secret generic packstation-database --from-file=url --from-file=migration-url
    kubectl create secret tls packstation-tls --cert tls.crt --key tls.key
    ```

2. **Write `values.yaml`.** `config` contains the settings of [packstation.yaml](configuration.md), and `internal.namespaces` the namespaces of your workers:

    ```yaml
    config:
      ui: {publicUrl: "https://packstation.example.org"}
      auth: {local: {enabled: true}}
    secrets: {database: packstation-database}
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

## Limits for requests

Each user can run 10 requests at the same time, not counting uploads and downloads. All tokens of a service account share this limit. Further requests wait up to 5 seconds and then get `429` with `Retry-After`.

A client has 60 seconds to receive a response, not counting downloads. Then the connection is closed.

With Compose and `podman kube play`, nginx also [limits the requests of each address](compose.md#limits-of-nginx).

## Sizing

Measured with 500 users working at the same time, in a company with 10,000 users and 2.5 million files:

| PostgreSQL | 4 GB of memory | 2 GB of memory |
|---|---|---|
| **Shipments**, half of the requests take less than | 0.2 s | 1.0 s |
| **Shipments**, 95 of 100 requests take less than | 0.2 s | 2.3 s |
| Processors in use | 2.3 | 4.4 |
| Size of the database | 19 GB | 19 GB |

For this size, give PostgreSQL 4 GB of memory and 4 processors:

```ini
shared_buffers = 512MB
effective_cache_size = 1500MB
```

The database of Docker Compose has 1 GB and 2 processors. It is for small sites and trials.

For about 10 seconds after a restart of PostgreSQL, pages load slowly.

These numbers are for reading pages, without uploads and scans at the same time. They don't apply to slower disks or many more files, so test with your own numbers. For workers, see [Files at the same time](workers.md#files-at-the-same-time).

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
