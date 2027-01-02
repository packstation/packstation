# Update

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

1. **[Back up the database.](backup.md#backup)** If the release notes announce a new major version of PostgreSQL, [move the database](backup.md#move-the-database) instead of steps 2 to 5.
2. **Replace `deploy`** with the one of the new version:

    ```bash
    cd /opt/packstation
    umask 022 # the containers have to read these files
    rm -r deploy
    cp -r /path/to/the/new/deploy deploy
    ```

3. **Set the new image** in `site/.env`:

    ```text
    PACKSTATION_IMAGE=ghcr.io/packstation/packstation:0.2.0
    ```

    The version of scanner-clamav is set in `deploy`. If you have set `SCANNER_CLAMAV_IMAGE`, copy the new version into your registry and change it too.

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

To see the version that Central Packstation runs, open **Administration**: it is below the menu.

Always update Central Packstation first. A worker from the previous release keeps working, but update it soon: it can miss things that a newer worker reports.

> [!WARNING]
> Update workers of 0.1 before you [renew the CA or let your company sign it](ca.md). They ignore the new certificate of the CA, and stop when the one that they joined with ends.

## Update on Kubernetes

1. Back up the database and the volumes.
2. Run `helm upgrade` for Packstation. It updates the tables before it starts.
3. Run `helm upgrade` for one worker after the other. Wait until the log shows `the scanner works` before the next one.

> [!WARNING]
> Don't use `helm rollback` after an update that changed the tables: the older version doesn't start. Restore the backup from step 1 instead.

## Which versions can I update from?

- **Skipping versions:** possible, unless the release notes say otherwise. `migrate` applies all missing changes to the tables, in order. If you skip versions, update the workers right away, too.
- **Older versions:** if an update changed the tables, the older version doesn't start. It fails with `schema version 2 is newer than this version of packstation knows (1)`, with the numbers of your versions.
- **Going back:** there is no command that reverts the tables. [Restore](backup.md#restore) the backup that you made before the update, with the old version. Changes made after the backup are lost.

If `migrate` fails with `migration N`, the changes before `N` stay in the database. Fix the cause and run it again, or restore the backup.
