# Kubernetes

Install Packstation with the [Helm charts](https://github.com/packstation/charts). [Install Packstation](#install-packstation) contains the steps. The README of the charts contains the steps for a trial, and all settings.

## What you need

- Kubernetes 1.25 or newer, and Helm 3.10 or newer.
- PostgreSQL 16 or newer, with backups. The charts don't install one for production. See [Sizing](deployment.md#sizing) for its memory and processors.
- A storage class whose volumes keep the permissions of files. Block storage does. With [S3](#volumes-or-s3), Central Packstation only needs a volume for its keys.
- A network plugin that supports NetworkPolicies. See [What runs where](#what-runs-where).
- A certificate, or cert-manager.
- For each worker, a node with 6 GB of free memory and 10 GB of free disk space.

## Install Packstation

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

## What runs where

[![Packstation in a Kubernetes cluster with two namespaces. Browsers and scripts connect to Central Packstation in the namespace packstation. Quarantine and release are each a volume or an S3 bucket. In the namespace packstation-worker, the worker connects to its gate and to ClamAV, and the gate connects to Central Packstation on port 9443. ClamAV has no outgoing connections. Only the pod signatures connects to the ClamAV update server.](images/kubernetes.svg)](images/kubernetes.svg)

NetworkPolicies limit each pod to these ports. To limit the addresses too, for example of the update server, set `networkPolicy` in the values of the charts. If your network plugin does not support them, every pod in the cluster can reach the port for workers, and ClamAV can reach the internet.

| Namespace | Pod | Can connect to |
|---|---|---|
| `packstation` | Central Packstation, one pod | The database, the identity provider or LDAP directory, and S3 |
| `packstation-worker` | Worker | The gate and ClamAV |
| `packstation-worker` | Gate | Central Packstation on port 9443 |
| `packstation-worker` | ClamAV | Nothing |
| `packstation-worker` | Signatures | The ClamAV update server |

A worker has a namespace of its own, because it processes files from people you may not trust.

There is one pod of Central Packstation. During an update or when its node fails, Packstation is not available until the pod has started again. To scan more files at the same time, [add workers](workers.md).

## Volumes or S3

Quarantine and release can each be a volume or an S3 bucket. If you have S3, use it for both: the files then don't depend on one node or on the size of a volume. By default, only one node at a time can use a volume, and several replicas of Packstation are planned.

Decide before the first upload, because no command moves files from a volume to a bucket. You need two buckets that are used only for Packstation, with versioning off. See [Storage](configuration.md#storage) and [S3 in the README of the charts](https://github.com/packstation/charts#s3).

## Before production

- Use a database with `sslmode=verify-full`.
- Allow port 9443 only for the namespaces or networks of your workers.
- With an Ingress, check that it allows large files and long uploads.
- Set [`config.tls.hstsMaxAge`](reverse-proxy.md#hsts), so that browsers only use HTTPS. If your Ingress controller already sends the header `Strict-Transport-Security`, leave it out.
- [Back up](backup.md) the database, the volumes and the key for local users, and try a restore.
