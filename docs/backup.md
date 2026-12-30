# Backup and update

Back up Packstation, restore it, move its database and update it. The steps use Compose. For Kubernetes, see [Back up](#back-up-on-kubernetes), [Restore](#restore-on-kubernetes) and [Update](#update-on-kubernetes).

Run the commands for Compose and `podman kube play` in the directory [`site`](compose.md#start-packstation), and those for Kubernetes in a copy of the [repository with the charts](https://github.com/packstation/charts).

## Commands

| | Compose | `podman kube play` | Kubernetes |
|---|---|---|---|
| Stop Packstation | `down` | `../deploy/kube/play.sh down` | `kubectl scale deployment/packstation --replicas 0` |
| Run a command while it is stopped | `run --rm central restored` | `../deploy/kube/play.sh run restored --yes` | `helm upgrade ... --set 'command={restored,--yes}'` |
| Start it again | `up -d` | `../deploy/kube/play.sh central` | `helm upgrade ...` without `command` |

## Backup

Packstation isn't a long-term storage. It deletes a file some time after its release has ended, so keep the original somewhere else.

| What | Where | Without it |
|---|---|---|
| Database | `pg_dump`, see below | Users, rights, policies and audit events are lost |
| Files | Volumes `quarantine` and `release` | Released files are lost |
| CA for workers | `ca.pem` in the volume `keys` | [Every worker has to join again](workers.md#replace-the-ca) |
| Key for local users | `local.key` in the volume `keys`, or your own Secret on Kubernetes | [All local users need a new setup code](sign-in.md#if-the-key-is-lost) |
| Settings | Directory `site`, or `values.yaml` and the other Secrets on Kubernetes | You have to set up the address, the sign-in, the certificate and your own changes again |

> [!WARNING]
> Keep the two keys in another place than the database. Together, the key for local users and the database contain the second factor of every local user. `site/secrets` also contains the private key of the certificate and the client secret, so protect its backup too.

Back up the database first, and the files after it. This way, the backup contains every file that the database references.

```bash
umask 077 # only you can read the new files
docker compose exec -T database pg_dump -Fc packstation > packstation.dump
docker compose cp central:/var/lib/packstation/keys keys # move it to another place than the database
```

With `podman kube play`, use `podman cp packstation-central-packstation:/var/lib/packstation/keys keys` for the keys.

### Back up on Kubernetes

Back up the database first, and the files after it. Packstation can keep running.

1. **Database.** Use the backup of your PostgreSQL. For the database from `examples/postgres.yaml`:

    ```bash
    umask 077 # only you can read the new files
    kubectl exec deployment/postgres -- pg_dump -Fc -U postgres packstation > packstation.dump
    ```

2. **Volumes.** Use snapshots of your storage or a backup tool, or copy the files:

    ```bash
    kubectl apply -f examples/volumes.yaml
    kubectl wait --for=condition=ready pod/volumes
    kubectl exec volumes -- tar -c -C /volumes --exclude lost+found keys quarantine release > volumes.tar
    kubectl delete pod volumes
    ```

    `volumes.tar` contains the CA for workers and the key for local users. Move it to another place than `packstation.dump`: together they contain the second factor of every local user.

3. **Secrets,** if you set `secrets.localKey`. The key for local users is then not in the backup of the volumes. Save the value of the Secret in another place than the database.

> [!WARNING]
> A tool that saves all volumes in one step can save the files before the database. Files that were uploaded in between are then missing after a restore. Start the tool after the backup of the database.

## Restore

A restored database is out of date: users that you blocked after the backup can sign in again, and revoked tokens work again. In restore mode, only admins can use Packstation until you have repeated these changes. You need the [exported audit events](audit-events.md#export-events) and `jq`.

On a new host, first copy the backup of `site` and the `deploy` of the same version to it.

1. **Restore the database** into an empty volume. Remove the containers first, so that a reboot does not start `central` too early:

    ```bash
    docker compose down
    docker compose up -d --wait database
    docker compose exec -T database pg_restore --exit-on-error -d packstation < packstation.dump
    ```

    Update the statistics of the database, which are not in the backup. Otherwise, lists can be slow at first:

    ```bash
    docker compose exec -T database psql -d packstation -c 'VACUUM ANALYZE'
    ```

    Restore the other volumes too. Use the newest copy of the two keys. This command copies `keys` into its volume and sets the owner. With `podman kube play`, the volume is `packstation-keys`:

    ```bash
    docker run --rm -v packstation_keys:/new -v "$PWD/keys:/old:ro,z" busybox \
      sh -c 'cp /old/* /new/ && chown -R 65532:65532 /new && chmod 600 /new/*'
    ```

2. **Turn on restore mode** before you start `central`:

    ```bash
    docker compose run --rm central restored
    ```

    The command asks for confirmation before it changes anything. In a script, use `--yes`. With `podman kube play`, always use it: `../deploy/kube/play.sh run restored --yes`, because that container can't prompt you. The command invalidates all browser sessions, join tokens and setup codes, stops unfinished releases, and pauses all other releases. The output lists the admins of the restored database.

3. **Block former admins.** An admin that you removed after the backup is an admin again. Repeat for each one:

    ```bash
    docker compose run --rm central block-user ada@example.org
    ```

4. **Start Packstation:**

    ```bash
    docker compose up -d
    ```

    Everyone except admins gets a notice that Packstation was restored. Their API requests, and those of service accounts, get `503` with `restore_mode`. Uploads, scans, releases and downloads are paused, also for admins.

5. **Find the lost changes** in the exported events. `since` is the time from step 2:

    ```bash
    jq -c --arg since 2026-12-28T18:00:00Z 'select(.time[:19] >= $since[:19] and .result == "ok" and (.action |
      IN("user.block", "role.update", "role.delete", "grant.delete", "grant.update", "group.delete", "group.remove_member", "token.revoke", "service_account.update",
        "service_account.disable", "local_user.update", "local_user.setup_code", "component.delete", "policy.save", "form.save", "submission.reject", "submission.cancel", "release.revoke"))) | {time, action, submission_id, release_id, details}' events.jsonl
    ```

    Repeat each change in the browser or with the API. For `local_user.setup_code`, create a new setup code, because the old password works again. For `submission.cancel`, reject the file, because an admin cannot cancel it.

    For `release.revoke`, revoke the release again. All other releases stay paused until step 7, so they can wait.

    Packstation also no longer knows which content was refused after the backup. If someone uploads it again, an automatic rule could release it. Add the hashes from the events, with the same `since`:

    ```bash
    jq -r --arg since 2026-12-28T18:00:00Z 'select(.time[:19] >= $since[:19] and .result == "ok" and (.action == "release.revoke" or
      (.action == "submission.reject" and .actor.type != "system") or (.action == "submission.scan" and .details.verdict == "MALICIOUS"))) | .digest.value' events.jsonl |
      docker compose exec -T database psql -d packstation -v ON_ERROR_STOP=1 -c 'CREATE TEMP TABLE refused (digest text)' \
        -c 'COPY refused FROM STDIN' -c 'INSERT INTO refused_contents SELECT digest FROM refused ON CONFLICT DO NOTHING'
    ```

    On Kubernetes, use `kubectl exec -i deployment/postgres -- psql -U postgres` instead of `docker compose exec -T database psql`.

    Files whose release was stopped are in **Shipments** under **Needs a retry**. After step 6, Packstation evaluates them again, and they wait for a new decision. Reject those that should not be released.

    Without exported events, revoke all tokens of service accounts, create new setup codes for all local users, and check all roles, groups and workers. Before step 6, also change automatic rules in the policy to `approval`, because nobody can tell which content was refused after the backup.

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
docker compose exec -T database psql -d packstation -c 'UPDATE instance SET finished_at = now() WHERE finished_at IS NOT NULL'
```

Restore mode should not last longer than a week. Workers cannot renew their certificates meanwhile, and have to join again if one expires.

> [!WARNING]
> If you skip step 2, `central` does not start: `the database was restored from a dump or moved to another server: run packstation restored first`. Packstation does not detect a restored copy of the volume or a snapshot of the host. In those cases, always run step 2 before `central` starts.

### Move the database

Packstation treats a dump and restore for a new server or a new major version of PostgreSQL like a restore, and `pg_upgrade` too. Remove the containers with `docker compose down` before you begin. Then run this instead of step 2:

```bash
docker compose run --rm central restored --moved
```

This doesn't invalidate or stop anything, and restore mode stays off. After `pg_upgrade`, also run `VACUUM ANALYZE` as in step 1. You don't need to run a command when a standby takes over.

### Restore on Kubernetes

These steps restore Packstation in a new namespace. Use the versions of the chart and of Packstation that you used for the backup, and update afterwards.

1. **Create the namespace and the Secrets** as for the first installation. If you set `secrets.localKey`, use the old value of `local-key`.

2. **Restore the database** into an empty one:

    ```bash
    kubectl apply -f examples/postgres.yaml
    kubectl rollout status deployment/postgres
    kubectl exec -i deployment/postgres -- pg_restore --exit-on-error -U postgres -d packstation < packstation.dump
    ```

    Update the statistics of the database, which are not in the backup. Otherwise, lists can be slow at first:

    ```bash
    kubectl exec deployment/postgres -- psql -U postgres -d packstation -c 'VACUUM ANALYZE'
    ```

3. **Install Packstation in restore mode.** The command `restored` runs instead of Packstation, which stays stopped:

    ```bash
    helm install packstation charts/packstation -f values.yaml --set 'command={restored,--yes}' --timeout 30m
    kubectl logs job/packstation-command
    ```

    > [!WARNING]
    > Packstation doesn't detect a restored snapshot of the database volume. Without `command`, it starts with the old database, and blocked users can sign in again.

4. **Block former admins.** An admin that you removed after the backup is an admin again. Repeat for each one:

    ```bash
    helm upgrade packstation charts/packstation -f values.yaml --set 'command={block-user,ada@example.org}'
    ```

5. **Restore the volumes:**

    ```bash
    kubectl apply -f examples/volumes.yaml
    kubectl wait --for=condition=ready pod/volumes
    kubectl exec -i volumes -- tar -x -C /volumes < volumes.tar
    kubectl delete pod volumes
    ```

    After a restore with another tool, [repair the permissions](https://github.com/packstation/charts#backup).

6. **Start Packstation:**

    ```bash
    helm upgrade packstation charts/packstation -f values.yaml
    ```

Then continue with step 5 of [Restore](#restore), "Find the lost changes". The time for `since` is in the log of step 3. Workers connect again automatically, because the CA is the same.

**If the volume `keys` is lost,** run `helm upgrade` with `--set 'command={ca,replace}'` before step 6. Then every worker has to join again. Unless the key for local users is in a Secret, also run it with `--set 'command={setup-code,ada}'` for each local user with an authenticator app, and give them the new setup codes.

## Update

1. Back up the database.
2. Replace `deploy` with the new one. Delete the old one first. Your settings are in `site`, so there is nothing to keep:

    ```bash
    cd /opt/packstation
    rm -r deploy
    cp -r /path/to/the/new/deploy deploy
    ```

3. If you have your own copies of files in `site`, for example `nginx.conf` or files in `kube`, compare them with the new files in `deploy`.
4. Set the new version of the image in `site/.env`.
5. Start all containers again in `site`, so that they use the new files. Packstation is not available for a moment, because the database is restarted too. `migrate` updates the tables before `central` starts.

    ```bash
    docker compose up -d --force-recreate
    ```

    With `podman kube play`, use `../deploy/kube/play.sh central`, and `../deploy/kube/play.sh worker` for a worker. `play.sh central` first gives running uploads and downloads 30 seconds to finish. Longer ones are cut and have to be started again, and new requests fail during this time.

6. Update the workers on other hosts one by one, with steps 2 to 5. Wait until the log shows `the scanner works` before you update the next one.

Always update Central Packstation first. A worker from the previous release keeps working, but update it soon: it can miss things that a newer worker reports.

### Update on Kubernetes

1. Back up the database and the volumes.
2. Run `helm upgrade` for Packstation. It updates the tables before it starts.
3. Run `helm upgrade` for one worker after the other. Wait until the log shows `the scanner works` before the next one.

> [!WARNING]
> Don't use `helm rollback` after an update that changed the tables: the older version doesn't start. Restore the backup from step 1 instead.
