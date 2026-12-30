# Backup and update

Back up Packstation, restore it, move its database and update it. The steps use Compose. For Kubernetes, see [Back up](#back-up-on-kubernetes), [Restore](#restore-on-kubernetes) and [Update](#update-on-kubernetes).

Run the commands for Compose and `podman kube play` in the directory [`site`](compose.md#start-packstation), and those for Kubernetes in a copy of the [repository with the charts](https://github.com/packstation/charts).

## Commands

| | Compose | `podman kube play` | Kubernetes |
|---|---|---|---|
| Stop Packstation | `docker compose down` | `../deploy/kube/play.sh down` | `kubectl scale deployment/packstation --replicas 0` |
| Run a command of Packstation, such as `restored` | `docker compose run --rm central restored` | `../deploy/kube/play.sh run restored --yes` | `helm upgrade packstation charts/packstation -f values.yaml --set 'command={restored,--yes}'` |
| Start Packstation | `docker compose up -d` | `../deploy/kube/play.sh central` | `helm upgrade packstation charts/packstation -f values.yaml` |

`restored` and `block-user` are commands of the program `packstation`, which is in the image. The commands above run it in a container of its own. For the other commands in this guide, such as those for the database, see [Use podman kube play](compose.md#use-podman-kube-play).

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
> Move the directory `keys` to another place than the database. It contains `ca.pem` and `local.key`. With `local.key` and the database, somebody can create the authenticator codes of every local user.
>
> Protect the backup of `site/secrets` too. It contains the private key of the HTTPS certificate and the client secret for single sign-on.
>
> For Kubernetes, see [Back up on Kubernetes](#back-up-on-kubernetes).

Back up the database first, and the files after it. This way, the backup contains every file that the database references.

Each backup gets its own directory:

```bash
backup=backup-$(date +%Y-%m-%d-%H%M%S)
(
  umask 077 # only you can read the new files
  mkdir "$backup"
  docker compose exec -T database pg_dump -Fc packstation > "$backup/packstation.dump"
  docker compose cp central:/var/lib/packstation/keys "$backup/keys" # move it to another place than the database
  docker run --rm -v packstation_quarantine:/volumes/quarantine:ro -v packstation_release:/volumes/release:ro busybox \
    tar -c -C /volumes quarantine release > "$backup/files.tar"
)
```

Then check that both files are complete. The backup is only usable if the first command shows no error, and the second one shows `** Block of NULs **`, the end of the archive:

```bash
docker compose exec -T database pg_restore -f /dev/null < "$backup/packstation.dump"
LC_ALL=C tar -tR < "$backup/files.tar" | tail -n 1
```

`files.tar` contains the uploaded and the released files, so it needs as much space as both volumes.

With `podman kube play`, use `podman cp packstation-central-packstation:/var/lib/packstation/keys "$backup/keys"` for the keys, and `podman run` with the volumes `packstation-quarantine` and `packstation-release` for the files.

### Back up on Kubernetes

Back up the database first, and the files after it. Packstation can keep running. The commands overwrite the files of an older backup, so move those to another directory first.

1. **Database.** Use the backup of your PostgreSQL. For the database from `examples/postgres.yaml`:

    ```bash
    umask 077 # only you can read the new files
    kubectl exec deployment/postgres -- pg_dump -Fc -U postgres packstation > packstation.dump
    ```

    Then check that the file is complete. The backup is only usable if this command shows no error:

    ```bash
    kubectl exec -i deployment/postgres -- pg_restore -f /dev/null < packstation.dump
    ```

2. **Volumes.** Use snapshots of your storage or a backup tool, or copy the files:

    ```bash
    umask 077 # only you can read the new file
    kubectl apply -f examples/volumes.yaml
    kubectl wait --for=condition=ready pod/volumes
    kubectl exec volumes -- tar -c -C /volumes --exclude lost+found keys quarantine release > volumes.tar
    kubectl delete pod volumes
    ```

    `volumes.tar` contains `ca.pem` and `local.key`. Move it to another place than `packstation.dump`: with `local.key` and the database, somebody can create the authenticator codes of every local user.

3. **Secrets,** if you set `secrets.localKey`. The key for local users is then not in the backup of the volumes. Save the value of the Secret in another place than the database.

> [!WARNING]
> A tool that saves all volumes in one step can save the files before the database. Files that were uploaded in between are then missing after a restore. Start the tool after the backup of the database.

## Restore

After a restore, Packstation starts in restore mode: only admins can use it until you end this mode. You can then check it before everyone else is back.

On a new host, first copy the backup of `site` and the `deploy` of the same version to it, and continue with step 2.

1. **On the same host, remove the old volumes.** `pg_restore` needs an empty database, otherwise it fails with `already exists`.

    > [!WARNING]
    > This deletes all users, settings, audit events, files and keys of Packstation on this host. Before you continue, check that you have `packstation.dump`, `files.tar` and `keys` and that they are [complete](#backup), and copy them to another host. If the old database still works, export what happened since the backup, or make another backup first.

    ```bash
    docker compose down
    docker volume rm packstation_database packstation_quarantine packstation_release packstation_keys
    ```

    With `podman kube play`, the names have a hyphen, for example `packstation-database`.

2. **Restore the database.** Set `backup` to the directory of the backup that you want to restore, and run step 3 in the same terminal:

    ```bash
    backup=backup-2026-12-30-180000
    docker compose up -d --wait database
    docker compose exec -T database pg_restore --exit-on-error -d packstation < "$backup/packstation.dump"
    ```

    Optional: update the statistics of the database, so that lists are fast from the start:

    ```bash
    docker compose exec -T database psql -d packstation -c 'VACUUM ANALYZE'
    ```

3. **Restore the files and the keys.** For `keys`, use the newest copy. If you keep it in another place, copy it to the directory of the backup first:

    ```bash
    docker compose create central # creates the volumes
    docker run --rm -i -v packstation_quarantine:/volumes/quarantine -v packstation_release:/volumes/release busybox \
      tar -x -C /volumes < "$backup/files.tar"
    docker run --rm -v packstation_keys:/new -v "$PWD/$backup/keys:/old:ro,z" busybox \
      sh -c 'cp /old/* /new/ && chown -R 65532:65532 /new && chmod 600 /new/*'
    ```

    With `podman kube play`, leave out the first command, and use `podman run` with the names that have a hyphen.

4. **Turn on restore mode** and confirm with `y`:

    ```bash
    docker compose run --rm central restored
    ```

    This ends all sessions, join tokens and setup codes, and pauses all releases. The output lists who can sign in as an admin. If somebody should not, [block them](#optional-repeat-changes-made-after-the-backup) before you start Packstation.

5. **Start Packstation:**

    ```bash
    docker compose up -d
    ```

6. **End restore mode:** sign in as an admin and select **End restore mode** at the top of any page. Everyone can work again.

    Changes made after the backup are lost, for example a blocked user or a revoked release. If you want to repeat some, do it [before you end restore mode](#optional-repeat-changes-made-after-the-backup).

7. **Confirm the releases:** a releaser [confirms or revokes](release-queue.md#confirm-releases-after-a-restore) each paused release, or an admin [confirms all at once](release-queue.md#confirm-all-releases). Then these files can be downloaded again.

Files that were uploaded after the backup have to be uploaded again.

> [!WARNING]
> Never skip step 4. Packstation refuses to start with a restored dump, but it does not detect a restored snapshot of the volume or the host.

### Move the database

Follow these steps for a new major version of PostgreSQL, or to move the database to another server. Packstation notices that the database came from a dump, and does not start until you run step 5. No data is lost, because Packstation is stopped before the dump.

If you have already replaced `deploy` and the database does not start, put the old `deploy` and image back first.

1. **Stop Packstation, and write the dump** with the old version of PostgreSQL:

    ```bash
    backup=backup-$(date +%Y-%m-%d-%H%M%S)
    docker compose stop central
    (umask 077; mkdir "$backup"; docker compose exec -T database pg_dump -Fc packstation > "$backup/packstation.dump")
    docker compose exec -T database pg_restore -f /dev/null < "$backup/packstation.dump" # checks that the dump is complete
    docker compose down
    ```

    Only continue if there was no error. Otherwise, start Packstation again with `docker compose up -d`, and repeat this step.

    With `podman kube play`, use `podman pod stop packstation-central` to stop it.

2. **For a new major version in `deploy`,** replace `deploy` and set the new image, see steps 2 to 4 of the [update](#update). Then go back to `site`.
3. **Remove the old volume of the database.** A new major version does not start with it. The files and keys are in other volumes and stay.

    > [!WARNING]
    > This deletes all users, settings and audit events on this host. Before you continue, copy `packstation.dump` from step 1 to another host.

    ```bash
    docker volume rm packstation_database
    ```

    With `podman kube play`, the volume is `packstation-database`. For your own PostgreSQL server, use a new, empty database instead, and change its [address](configuration.md#database).

4. **Restore the database** as in [step 2 of the restore](#restore), with the directory from step 1.
5. **Confirm the move, and start Packstation:**

    ```bash
    docker compose run --rm central restored --moved
    docker compose up -d
    ```

    This doesn't invalidate or stop anything, and restore mode stays off. Use `--moved` only with the dump from step 1. With an older dump, blocked users and revoked tokens work again, and nothing warns you.

After `pg_upgrade`, run `VACUUM ANALYZE` and step 5. You don't need to run a command when a standby takes over.

### Restore on Kubernetes

These steps restore Packstation in a new namespace. Use the versions of the chart and of Packstation that you used for the backup, and update afterwards.

1. **Create the namespace and the Secrets** as for the first installation. If you set `secrets.localKey`, use the old value of `local-key`.

2. **Restore the database** into an empty one:

    ```bash
    kubectl apply -f examples/postgres.yaml
    kubectl rollout status deployment/postgres
    kubectl exec -i deployment/postgres -- pg_restore --exit-on-error -U postgres -d packstation < packstation.dump
    ```

    Optional: update the statistics of the database, so that lists are fast from the start:

    ```bash
    kubectl exec deployment/postgres -- psql -U postgres -d packstation -c 'VACUUM ANALYZE'
    ```

3. **Install Packstation in restore mode.** The command `restored` runs instead of Packstation, which stays stopped:

    ```bash
    helm install packstation charts/packstation -f values.yaml --set 'command={restored,--yes}' --timeout 30m
    kubectl logs job/packstation-command
    ```

    The log lists who can sign in as an admin. If somebody should not, [block them](#optional-repeat-changes-made-after-the-backup) before you start Packstation.

    > [!WARNING]
    > Packstation doesn't detect a restored snapshot of the database volume. Without `command`, it starts with the old database, and blocked users can sign in again.

4. **Restore the volumes:**

    ```bash
    kubectl apply -f examples/volumes.yaml
    kubectl wait --for=condition=ready pod/volumes
    kubectl exec -i volumes -- tar -x -C /volumes < volumes.tar
    kubectl delete pod volumes
    ```

    After a restore with another tool, [repair the permissions](https://github.com/packstation/charts#backup).

5. **Start Packstation:**

    ```bash
    helm upgrade packstation charts/packstation -f values.yaml
    ```

Then continue with [step 6 of the restore](#restore), "End restore mode".

**Workers** need no new join token, because the CA is the same. If they still use the address of the old namespace, run `helm upgrade` for each one with the new address in `config.worker.url`, such as `https://packstation-internal.NAMESPACE.svc:9443`.

**If the volume `keys` is lost,** run `helm upgrade` with `--set 'command={ca,replace}'` before step 5. Then every worker has to join again. Unless the key for local users is in a Secret, also run it with `--set 'command={setup-code,ada}'` for each local user with an authenticator app, and give them the new setup codes.

### Optional: repeat changes made after the backup

A restored database is as old as the backup. Users that you blocked since then can sign in again, revoked tokens work again, and removed admins are admins again. If you remember what changed, repeat it in the browser before you end restore mode.

**To block somebody before Packstation starts,** for example a former admin (for Kubernetes, see [Commands](#commands)):

```bash
docker compose run --rm central block-user ada@example.org
```

**To look up what changed,** you need the [exported audit events](audit-events.md#export-events) and `jq`. This lists what was blocked, changed, deleted, revoked or rejected. The time is in the output of `restored`, after `look at exported audit events since`:

```bash
since=2026-12-28T18:00:00Z
jq -c --arg since "$since" 'select(.time >= $since and .result == "ok"
  and (.action | test("\\.(block|update|delete|remove_member|revoke|disable|setup_code|save|reject|cancel)$")))
  | {time, action, submission_id, release_id, details}' events.jsonl
```

- **`local_user.setup_code`:** create a new setup code, because the old password works again.
- **`release.revoke`:** revoke the release again before you confirm the others.
- **`submission.reject` and `submission.cancel`:** reject the file again. It is in **Shipments**.

**Without exported events,** revoke all tokens of service accounts, create new setup codes for all local users, and check roles, groups and workers.

**If your policy releases files automatically,** Packstation no longer knows which files were refused after the backup. If someone uploads one again, a rule could release it. Either change these rules to `action: review`, or add the refused files to the database again. Packstation stores the SHA-256 of each. Run this in the same terminal, because it uses `since` from above:

```bash
# 1. Write the SHA-256 of each refused file to refused.txt
jq -r --arg since "$since" 'select(.time >= $since and .result == "ok" and (.action == "release.revoke"
  or (.action == "submission.reject" and .actor.type != "system")
  or (.action == "submission.scan" and .details.verdict == "MALICIOUS")))
  | .digest.value' events.jsonl > refused.txt

# 2. Add them to the database
docker compose exec -T database psql -d packstation -v ON_ERROR_STOP=1 \
  -c 'CREATE TEMP TABLE refused (digest text)' \
  -c 'COPY refused FROM STDIN' \
  -c 'INSERT INTO refused_contents SELECT digest FROM refused ON CONFLICT DO NOTHING' < refused.txt
```

On Kubernetes, use `kubectl exec -i deployment/postgres -- psql -U postgres` instead of `docker compose exec -T database psql`.

### If something is different after a restore

| What you see | What to do |
|---|---|
| `central` does not start: `run packstation restored first` | Turn on restore mode, step 4 |
| API requests get `503` with `restore_mode` | End restore mode, step 6 |
| `409 evaluation_outdated` for a release request | Packstation has evaluated the file again. Check the file, then repeat the request |
| A file is under **Needs a retry** in **Shipments** | Its release was stopped by the restore. It waits for a new decision |
| Many events `release.file_missing` | Check that the volume `release` is the right one |
| The log shows files without a record in the database | They were uploaded or released after the backup. Packstation deletes them one day after the end of restore mode. If you do not expect them, first check that the volumes and the database belong together |
| The log shows more than 100 of these files, and they stay | See below |
| A worker cannot connect | If it was added after the backup, [add it again](workers.md#register-a-worker). Otherwise, [let it join again](workers.md#replace-a-join-token) |

**More than 100 files without a record** are not deleted if `central` was off in the days after the end of restore mode, or if the storage does not belong to this database. First check that the volumes and the database belong together. Then let Packstation delete the files after one more day:

```bash
docker compose exec -T database psql -d packstation -c 'UPDATE instance SET finished_at = now() WHERE finished_at IS NOT NULL'
```

**To end restore mode with the API,** you need the [access token](api.md) of an admin from your identity provider. Local and LDAP users have none, and service accounts get `503`, also with the role `admin`. Without such a token, use the browser.

```bash
at=$(curl -s -H "Authorization: Bearer $token" https://packstation.example.org/api/v1/restore | jq .restored_at)
curl -s -H "Authorization: Bearer $token" -H 'Content-Type: application/json' https://packstation.example.org/api/v1/restore/finish -d "{\"restored_at\": $at}"
```

The audit event `instance.finish_restore` contains the number of paused releases (`paused_releases`) and of those with a missing file (`missing_files`, or `null` if the storage did not respond). In `instance.restore`, `paused_releases` also counts releases that have expired since the backup, and `paused_releases_expired` contains their number.

## Update

An installation with Compose or `podman kube play` has two directories. An update replaces `deploy`. `site` is yours, and only the version of the image changes there:

```text
/opt/packstation
|-- deploy                 from Packstation, replaced by an update
|   |-- compose            files for Compose
|   |-- kube               play.sh and files for podman kube play
|   |-- example            what you copied to site at the start
|   `-- ...                settings of nginx
`-- site                   yours, kept by an update
    |-- .env               image and version
    |-- packstation.yaml   settings of Packstation
    |-- compose.yaml       your changes to the Compose files
    |-- secrets            certificate, join token, client secret
    |-- ca                 your own CAs
    `-- nginx.conf, kube   only if you made your own copies
```

The database, the uploaded files and the keys are in volumes, not in these directories.

1. **[Back up the database.](#backup)** If the release notes announce a new major version of PostgreSQL, [move the database](#move-the-database) instead of steps 2 to 5.
2. **Replace `deploy`** with the one of the new version:

    ```bash
    cd /opt/packstation
    umask 022 # the containers have to read these files
    rm -r deploy
    cp -r /path/to/the/new/deploy deploy
    ```

3. **Set the new image** in `site/.env`:

    ```text
    PACKSTATION_IMAGE=packstation:1.1.0
    ```

    The version of scanner-clamav is set in `deploy`. On a host with a worker, make its new image available too: `make image` builds both.

4. **Only if you have your own `site/nginx.conf` or files in `site/kube`:** compare them with the new files in `deploy`.
5. **Start all containers again,** so that they use the new files. Packstation is not available for a moment, because the database is restarted too. `migrate` updates the tables before `central` starts.

    ```bash
    cd /opt/packstation/site
    docker compose up -d --force-recreate
    ```

    With `podman kube play`, use `../deploy/kube/play.sh central`, and `../deploy/kube/play.sh worker` for a worker.

    Both first give running uploads and downloads 30 seconds to finish. Longer ones are cut and have to be started again, and new requests fail during this time.

    **If the command doesn't finish,** and `docker compose logs database` shows `could not open file "/etc/postgresql/pg_hba.conf": Permission denied`, the containers can't read `deploy`. Stop the command with Ctrl+C, and repair the permissions. Don't do this for `site`, because it contains secrets:

    ```bash
    chmod -R a+rX ../deploy
    docker compose up -d
    ```

6. **Update the workers on other hosts** one by one, with steps 2 to 5. Wait until the log shows `the scanner works` before you update the next one.

Always update Central Packstation first. A worker from the previous release keeps working, but update it soon: it can miss things that a newer worker reports.

### Update on Kubernetes

1. Back up the database and the volumes.
2. Run `helm upgrade` for Packstation. It updates the tables before it starts.
3. Run `helm upgrade` for one worker after the other. Wait until the log shows `the scanner works` before the next one.

> [!WARNING]
> Don't use `helm rollback` after an update that changed the tables: the older version doesn't start. Restore the backup from step 1 instead.
