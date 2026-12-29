# Packstation in kind

Only for tests: the database has no backups, and the certificates come from a CA of the cluster.

You get a kind cluster with Central Packstation built from your checkout, PostgreSQL, S3 for both stores, Keycloak with two
realms, and one worker with ClamAV. There are users for each role and three sample files: one waits for a release, one is
released for 60 days, and the EICAR test file is rejected.

You need `kind`, `kubectl`, `helm`, `openssl`, `curl`, `git`, Podman (or Docker with `ENGINE=docker`), and about 5 GB of free
memory.

## Start

```bash
contrib/kind/up.sh
```

Run it again to bring your changes into the cluster. The data stays.

| Variable | Default | Meaning |
|---|---|---|
| `IMAGE` | built from the checkout | Image to use instead |
| `CHARTS` | cloned at a fixed commit | Directory of [the charts](https://github.com/packstation/charts) |
| `PORT`, `KEYCLOAK_PORT` | `8543`, `8544` | Ports on 127.0.0.1 |
| `MEMORY`, `CPUS` | `4g`, `4` | Limits of the node |

## Sign in

Open `https://packstation.localhost:8543`. The usernames and passwords are in `contrib/kind/.state/sign-in.txt`.

## Stop

```bash
contrib/kind/stop.sh   # keeps the data, start.sh starts again
contrib/kind/down.sh   # removes everything
```

## Not included

Backups, email notifications, LDAP, a second worker, metrics, an Ingress. Upload only files up to 20 MB.
A first start takes 5 to 15 minutes. Tested on Linux with rootless Podman and with Docker, not on macOS.
