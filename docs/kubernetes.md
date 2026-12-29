# Kubernetes

Install Packstation with the [Helm charts](https://github.com/packstation/charts). [Deployment](deployment.md#kubernetes) contains the steps. The README of the charts contains the steps for a trial, and all settings.

## What you need

- Kubernetes 1.25 or newer, and Helm 3.10 or newer.
- PostgreSQL with backups. The charts don't install one for production.
- A storage class whose volumes keep the permissions of files. Block storage does. Or an S3 bucket for the files.
- A network plugin that supports NetworkPolicies. See [What runs where](#what-runs-where).
- A certificate, or cert-manager.
- For each worker, a node with 5 GB of free memory and 16 GB of free disk space.

## What runs where

[![Packstation in a Kubernetes cluster with two namespaces. Browsers and scripts connect to Central Packstation in the namespace packstation. In the namespace packstation-worker, the worker connects to its gate and to ClamAV, and the gate connects to Central Packstation on port 9443. ClamAV has no outgoing connections. Only the pod signatures connects to the ClamAV update server.](images/kubernetes.svg)](images/kubernetes.svg)

NetworkPolicies limit each pod to these ports. To limit the addresses too, for example of the update server, set `networkPolicy` in the values of the charts. If your network plugin does not support them, every pod in the cluster can reach the port for workers, and ClamAV can reach the internet.

| Namespace | Pod | Can connect to |
|---|---|---|
| `packstation` | Central Packstation, one pod | The database, the identity provider and S3 |
| `packstation-worker` | Worker | The gate and ClamAV |
| `packstation-worker` | Gate | Central Packstation on port 9443 |
| `packstation-worker` | ClamAV | Nothing |
| `packstation-worker` | Signatures | The ClamAV update server |

A worker has a namespace of its own, because it processes files from people you may not trust.

There is one pod of Central Packstation. During an update or when its node fails, Packstation is not available until the pod has started again. To scan more files at the same time, [add workers](workers.md).

## Before production

- Use a database with `sslmode=verify-full`.
- Allow port 9443 only for the namespaces or networks of your workers.
- With an Ingress, check that it allows large files and long uploads.
- [Back up](backup.md) the database, the volumes and the key for local users, and try a restore.
