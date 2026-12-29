# Deployment

Run Packstation, its database and a worker on one host with Compose. To run the worker on another host, see [Worker on another host](#worker-on-another-host). With Podman, you can also [use podman kube play](#use-podman-kube-play) instead of Compose.

## Choose a layout

| | One host | Workers on other hosts |
|---|---|---|
| Use it for | Trying it out, small sites | Scanning more files at the same time, or keeping the scanner away from the files and the database |
| Hosts | 1 with 10 GB of memory | 1 with 3 GB of memory, and 1 for each worker. See [Set up ClamAV](workers.md#set-up-clamav) for its memory. |
| Open ports | 443 | 443, and 9443 only for the hosts of the workers |

Central Packstation is the server with the web interface and the API. Its container is called `central`. In the diagrams, names in a fixed-width font are names of containers.

[![One host runs Central Packstation and a worker. Browsers and scripts connect to nginx on port 443, and nginx passes the requests to Central Packstation. Central Packstation connects to the database, the quarantine and the released files, and optionally to an identity provider outside the host. The worker connects to the gate and to clamav. The gate connects to Central Packstation on port 9443 with mutual TLS. The container signatures downloads virus signatures from the ClamAV update server for clamav.](images/one-host.svg)](images/one-host.svg)

## What you need

- Podman or Docker, and Compose v2. Run Podman as a normal user, without root. The files were tested this way with Podman 4.9 and 5.7, with Podman 6.1 and SELinux on Fedora 45, and with Docker.
- 10 GB of memory with a worker, or 3 GB without.
- 20 GB of disk space, and more for the files.
- A host name for Packstation, and a certificate for it.

## Start Packstation

1. **Allow port 443 without root.** nginx runs as a normal user in the network of the host:

    ```bash
    echo net.ipv4.ip_unprivileged_port_start=443 | sudo tee /etc/sysctl.d/90-packstation.conf
    sudo sysctl --system
    ```

    Every user of the host can then open ports 443 and higher. If you do not want this, change both ports in `nginx.conf` to `8443`, and redirect port 443 in the firewall. With nftables, in `/etc/nftables.conf`:

    ```text
    table inet packstation {
      chain prerouting {
        type nat hook prerouting priority dstnat;
        tcp dport 443 redirect to :8443
      }
    }
    ```

2. **Copy the directory [deploy](../deploy)** to the host, for example to `/opt/packstation`. Run the next commands in its directory `compose`.

3. **Name the image** in a new file `.env`. `make image` builds it.

    ```bash
    PACKSTATION_IMAGE=packstation:1.0.0
    ```

    If you use a registry, reference the image by its digest: `registry.example.org/packstation@sha256:...`.

4. **Create the key** for [local users](sign-in.md#local-users):

    ```bash
    mkdir -m 700 secrets
    openssl rand -base64 32 > secrets/local-key
    chmod 644 secrets/local-key
    ```

    The user in the container has a different ID than your user, so the file must be world-readable. The permissions of the directory protect it on the host.

5. **Add the certificate** as `secrets/tls/tls.crt`, followed by the intermediate certificates, and the private key as `secrets/tls/tls.key`:

    ```bash
    mkdir secrets/tls
    install -m 644 /path/to/fullchain.pem secrets/tls/tls.crt
    install -m 644 /path/to/privkey.pem secrets/tls/tls.key
    ```

    When you renew the certificate, repeat the last two commands and run `docker compose -f compose.central.yaml exec nginx nginx -s reload`.

6. **Set the address** `ui.publicUrl` in `packstation.yaml`. To sign in with an identity provider, add `auth.oidc` there and remove the comments in front of `oidc-client-secret` in `compose.central.yaml`. See [Sign-in](sign-in.md) and [Configuration](configuration.md).

7. **Create the first admin:**

    ```bash
    docker compose -f compose.central.yaml run --rm central init --admin-user ada
    ```

    This starts the database, creates the tables and the CA for workers, and prints a setup code. With an identity provider, use `--admin-group` and the name of a group instead.

8. **Start Packstation:**

    ```bash
    docker compose -f compose.central.yaml up -d
    ```

9. **Start the containers after a reboot.** Docker does this itself. With Podman, turn on its service for your user:

    ```bash
    systemctl --user enable podman-restart.service
    sudo loginctl enable-linger "$USER"
    ```

    It starts all your containers that have the restart policy `always`.

10. **Open the address.** At `/setup`, use the setup code to choose a password and connect an authenticator app.

## Add a worker

1. **Register the worker** at **Administration > Workers** with the scanner `clamav`. Save the join token:

    ```bash
    install -T -m 644 /dev/stdin secrets/join-token
    ```

    Paste the token, press Enter and then Ctrl+D. If you see `cannot overwrite directory`, the worker was started without the token, and Compose created an empty directory with its name. Remove it with `rmdir secrets/join-token`, and repeat the command.

2. **Add its address** to `.env`. On the same host, this is the name of the container:

    ```bash
    PACKSTATION_WORKER_URL=https://central:9443
    ```

3. **Start everything together.** Use both files in every command from now on.

    ```bash
    docker compose -f compose.central.yaml -f compose.worker.yaml up -d
    ```

4. **Check the log:**

    ```bash
    docker compose -f compose.central.yaml -f compose.worker.yaml logs -f worker
    ```

    After about a minute, it shows `the scanner works`. Until then, the worker logs that it cannot reach ClamAV.

### Worker on another host

[![Host A runs nginx, Central Packstation, the database, the quarantine and the released files. Hosts B and C each run a worker with its own gate, clamav and signatures. Each gate connects to Central Packstation on host A on port 9443 with mutual TLS. The container signatures on each host connects to the ClamAV update server.](images/worker-hosts.svg)](images/worker-hosts.svg)

1. In `compose.central.yaml`, remove the comment in front of `ports`. Use an address that only the other host can reach. Run `docker compose -f compose.central.yaml up -d` again.
2. Copy `deploy` to the other host, and run the next commands there in its directory `compose`.
3. Make the image available on that host: use a registry, or copy it with `docker save` and `docker load`.
4. Create `.env`. The URL uses a host name or IP address of Central Packstation. The certificate doesn't need to include it:

    ```bash
    PACKSTATION_IMAGE=packstation:1.0.0
    PACKSTATION_WORKER_URL=https://packstation.internal:9443
    ```

    The container `gate` connects to this address. The worker reaches Central Packstation only through it.

5. [Register the worker](workers.md#register-a-worker), and save its join token:

    ```bash
    mkdir -m 700 secrets
    install -T -m 644 /dev/stdin secrets/join-token
    ```

    Paste the token, press Enter and then Ctrl+D. If you see `cannot overwrite directory`, the worker was started without the token, and Compose created an empty directory with its name. Remove it with `rmdir secrets/join-token`, and repeat the command.
6. Start the worker and check its log:

    ```bash
    docker compose -f compose.worker.yaml up -d
    docker compose -f compose.worker.yaml logs -f worker
    ```

### More workers

Add workers to scan more files at the same time. Each one is registered on its own and has its own ClamAV. Repeat the steps for a [worker on another host](#worker-on-another-host).

For another worker on the same host, use a second copy of `deploy`. Give it its own project name in its `.env`:

```bash
COMPOSE_PROJECT_NAME=packstation-worker-2
```

If Central Packstation is on this host too, and Podman 5 runs as a normal user, set `PACKSTATION_WORKER_URL=https://host.containers.internal:9443`: a container cannot reach the address of its own host there.

When a worker stops, the others take over its scans. To let one worker scan more files instead, see [Files at the same time](workers.md#files-at-the-same-time).

> [!NOTE]
> Central Packstation doesn't support multiple replicas yet, so run only one. Rate limits and session refresh still rely on in-memory state. Replica support is planned.

## Use podman kube play

The files in [deploy/kube](../deploy/kube) start the same containers with `podman kube play`, without Compose. They were tested without root with Podman 4.9 and 5.7, and with Podman 6.1 and SELinux on Fedora 45. Settings, secrets and the versions of the images stay in `deploy/compose`, so keep both directories.

1. **Prepare the host** with steps 1 to 6 of [Start Packstation](#start-packstation). Where those steps change `compose.central.yaml`, change `deploy/kube/central.yaml` instead.

2. **Create the first admin.** Run this and the next commands in `deploy/kube`:

    ```bash
    ./play.sh run init --admin-user ada
    ```

3. **Start Packstation:**

    ```bash
    ./play.sh central
    ```

4. **Add a worker.** Register it and set its address with steps 1 and 2 of [Add a worker](#add-a-worker). Then start it and check its log:

    ```bash
    ./play.sh worker
    podman logs -f packstation-worker-packstation
    ```

5. **Start the containers after a reboot** with step 9 of [Start Packstation](#start-packstation).

For the other parts of this guide, use these commands:

| Compose | `podman kube play` |
|---|---|
| `up -d` | `./play.sh central`, `./play.sh worker` or both |
| `run --rm central ...` | `./play.sh run ...` |
| `down` | `./play.sh down` |
| `up -d --wait database` | `./play.sh database` |
| `exec -T database ...` | `podman exec -i packstation-database-postgres ...` |
| `exec nginx nginx -s reload` | `podman exec packstation-nginx-nginx nginx -s reload` |
| `ports` in `compose.central.yaml` | `ports` in `central.yaml` |
| `COMPOSE_PROJECT_NAME` in `.env` | `PACKSTATION_NAME` in `.env` |

`./play.sh central` starts the database, `central` and nginx again, also when nothing has changed. This stops running uploads and downloads. `./play.sh down` removes the containers and keeps the volumes.

For a second instance on the same host, set another `PACKSTATION_NAME` in its `.env`. Otherwise it replaces the containers of the first one.

Podman 4 ignores the limits for the number of processes in these files, and allows 2048 for each container.

The two ways have different volumes. To change from one to the other, make a [backup](#backup) and [restore](#restore) it.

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

### Use your own reverse proxy

Put your proxy in front of nginx, and tell nginx its address in the `server` block of `nginx.conf`. Otherwise all users share one limit:

```nginx
set_real_ip_from 10.0.0.7;
real_ip_header   X-Forwarded-For;
```

Make sure that your proxy passes uploads and downloads on without storing them first, and has no time limit for a whole request. It must replace `X-Forwarded-For`, or add the address of the client at its end.

> [!WARNING]
> Check the IP address in a new [audit event](audit-events.md) from another computer. If all users have the same address, failed sign-ins of one user block the others. This happens with Podman without root when a container publishes a port: every client appears with the address of the container.

## Networks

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

If a host has no access to the internet, copy `daily.cvd`, `main.cvd` and `bytecode.cvd` into the volume `signatures` at least every two days.

## Before production

- [ ] `ui.publicUrl` has the right host name, and the certificate is valid for it.
- [ ] Audit events show the IP addresses of the users.
- [ ] Only port 443 is open to users. Port 9443 is closed, or only open to the hosts of your workers.
- [ ] The directory `secrets` has mode `0700`, and is in no Git repository.
- [ ] The first admin has signed in, and a second admin exists.
- [ ] A test upload has the result `CLEAN`, and the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) is rejected.
- [ ] [Audit events](audit-events.md) are exported to another system.
- [ ] You get an alert when files are waiting or a worker is down. See [Monitoring](monitoring.md).
- [ ] The [upload limits](configuration.md#uploads) fit your disk.
- [ ] You have restored a backup once.

If you use a database or an S3 server on another host, also check that `sslmode` is `verify-full` and that `allowHttp` is not set.

## Backup

Packstation isn't a long-term storage. It deletes a file some time after its release has ended, so keep the original somewhere else.

| What | Where | Without it |
|---|---|---|
| Database | `pg_dump`, see below | Users, rights, policies and audit events are lost |
| Files | Volumes `quarantine` and `release` | Released files are lost |
| CA for workers | Volume `keys` | [Every worker has to join again](workers.md#replace-the-ca) |
| Key for local users | `secrets/local-key` | All local users need a new setup code |

> [!WARNING]
> Keep the two keys in another place than the database. Together, `local-key` and the database contain the second factor of every local user.

Back up the database first, and the files after it. This way, the backup contains every file that the database references.

```bash
umask 077 # only you can read the new file
docker compose -f compose.central.yaml exec -T database pg_dump -Fc packstation > packstation.dump
```

## Restore

A restored database is out of date: users that you blocked after the backup can sign in again, and revoked tokens work again. In restore mode, only admins can use Packstation until you have repeated these changes. You need the [exported audit events](audit-events.md#export-events) and `jq`.

1. **Restore the database** into an empty volume. Remove the containers first, so that a reboot does not start `central` too early:

    ```bash
    docker compose -f compose.central.yaml down
    docker compose -f compose.central.yaml up -d --wait database
    docker compose -f compose.central.yaml exec -T database pg_restore --exit-on-error -d packstation < packstation.dump
    ```

    Restore the other volumes too. Use the newest copy of the two keys.

2. **Turn on restore mode** before you start `central`:

    ```bash
    docker compose -f compose.central.yaml run --rm central restored
    ```

    The command asks for confirmation before it changes anything. In a script, use `--yes`. With `podman kube play`, always use it: `./play.sh run restored --yes`, because that container can't prompt you. The command invalidates all browser sessions, join tokens and setup codes, stops unfinished releases, and pauses all other releases. The output lists the admins of the restored database.

3. **Block former admins.** An admin that you removed after the backup is an admin again. Repeat for each one:

    ```bash
    docker compose -f compose.central.yaml run --rm central block-user ada@example.org
    ```

4. **Start Packstation:**

    ```bash
    docker compose -f compose.central.yaml up -d
    ```

    Everyone except admins gets a notice that Packstation was restored. Their API requests, and those of service accounts, get `503` with `restore_mode`. Uploads, scans, releases and downloads are paused, also for admins.

5. **Find the lost changes** in the exported events. `since` is the time from step 2:

    ```bash
    jq -c --arg since 2026-12-28T18:00:00Z 'select(.time[:19] >= $since[:19] and .result == "ok" and (.action |
      IN("user.block", "grant.delete", "grant.update", "group.delete", "group.remove_member", "token.revoke", "service_account.update",
        "service_account.disable", "local_user.update", "local_user.setup_code", "component.delete", "policy.save", "form.save", "submission.reject", "submission.cancel", "release.revoke"))) | {time, action, submission_id, release_id, details}' events.jsonl
    ```

    Repeat each change in the browser or with the API. For `local_user.setup_code`, create a new setup code, because the old password works again. For `submission.cancel`, reject the file, because an admin cannot cancel it.

    For `release.revoke`, revoke the release again. All other releases stay paused until step 7, so they can wait.

    Files whose release was stopped are in **Shipments** under **Needs a retry**. After step 6, Packstation evaluates them again, and they wait for a new decision. Reject those that should not be released.

    Without exported events, revoke all tokens of service accounts, create new setup codes for all local users, and check all roles, groups and workers.

6. **Turn off restore mode:** sign in as an admin and select **End restore mode** at the top of any page. Or use the API with the [access token](api.md) of an admin:

    ```bash
    at=$(curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/restore | jq .restored_at)
    curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' https://packstation.example.org/api/v1/restore/finish -d "{\"restored_at\": $at}"
    ```

    Packstation continues without a restart. Files that were uploaded after the backup have to be uploaded again, and files that were released after it need a new release. Packstation deletes the old copies from quarantine and the release store after one day. Until then, Packstation logs the number of these files once an hour. If you do not expect them, check that the volumes and the database belong together.

7. **Confirm the releases:** a releaser [confirms or revokes](release-queue.md#confirm-releases-after-a-restore) each release from before the backup. An admin can also [confirm all at once](release-queue.md#confirm-all-releases). Until then, these files can't be downloaded.

    Decisions made after the backup are lost: a file that was rejected is waiting for release again, and a file that was released again and then revoked only shows as expired. Packstation doesn't release any of these files without a manual decision. Before the first release, compare with the events from step 5, and reject these files again.

    After step 6, Packstation evaluates all waiting files again in the background. A release request with an `evaluation_id` from before that returns `409 evaluation_outdated`. Check the file again before you repeat the request: it may have been rejected after the backup.

    The audit event `instance.finish_restore` contains the number of paused releases (`paused_releases`) and the number of those with a missing file (`missing_files`). For each lost file there is an event `release.file_missing`. If many are missing, check first that the right volume is in use. `missing_files` is `null` if the storage did not respond.

    In the event `instance.restore`, `paused_releases` also counts releases that have expired since the backup. You don't need to confirm these. `paused_releases_expired` contains their number.

**If the log shows that more than 100 files have no record in the database,** `central` was not running in the week after step 6, or the storage does not belong to this database. Packstation then deletes none of these files. Check first that the volumes and the database are the right ones. Then let Packstation delete them after one more day:

```bash
docker compose -f compose.central.yaml exec -T database psql -d packstation -c 'UPDATE instance SET finished_at = now() WHERE finished_at IS NOT NULL'
```

Restore mode should not last longer than a week. Workers cannot renew their certificates meanwhile, and have to join again if one expires.

> [!WARNING]
> If you skip step 2, `central` does not start: `the database was restored from a dump or moved to another server: run packstation restored first`. Packstation does not detect a restored copy of the volume or a snapshot of the host. In those cases, always run step 2 before `central` starts.

### Move the database

Packstation treats a dump and restore for a new server or a new major version of PostgreSQL like a restore, and `pg_upgrade` too. Remove the containers with `docker compose -f compose.central.yaml down` before you begin. Then run this instead of step 2:

```bash
docker compose -f compose.central.yaml run --rm central restored --moved
```

This doesn't invalidate or stop anything, and restore mode stays off. You don't need to run a command when a standby takes over.

## Update

1. Back up the database.
2. Copy the new `deploy` over the old one, and keep `packstation.yaml`, `.env`, `secrets` and your changes in `compose.central.yaml` and `nginx.conf`.
3. Set the new version of the image in `.env`.
4. Run `docker compose -f compose.central.yaml -f compose.worker.yaml up -d`, or without `compose.worker.yaml` if you do not use it on this host. `migrate` updates the tables before `central` starts.
5. Update the workers on other hosts one by one. Copy the new `deploy` there too, set the new version in `.env`, and run `docker compose -f compose.worker.yaml up -d`. Wait until the log shows `the scanner works` before you update the next one.

Always update Central Packstation first. A worker from the previous release keeps working, but update it soon: it can miss things that a newer worker reports.
