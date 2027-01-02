# podman kube play

The files in [deploy/kube](https://github.com/packstation/packstation/blob/v0.1.2/deploy/kube) start the same containers with `podman kube play`, without Compose. They were tested without root with Podman 4.9 and 5.7, and with Podman 6.1 and SELinux on Fedora 45. The settings are the same as for Compose, in `site`.

Follow the steps of [Start Packstation](compose.md#start-packstation) with these changes:

- **Step 3:** add `--kube-play` to `deploy/install.sh`.
- **Step 4:** start Central Packstation, then the worker:

    ```bash
    cd site
    ../deploy/kube/play.sh central
    ../deploy/kube/play.sh worker
    ```

- **Step 6:** the log of the worker is in `podman logs -f packstation-worker-packstation`.

`compose.yaml` and `COMPOSE_FILE` have no effect here. For the steps in other guides, use these commands instead. `play.sh` means `../deploy/kube/play.sh`:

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

`play.sh central` starts the database, `central` and nginx again, also when nothing has changed. `play.sh down` removes the containers and keeps the volumes. Both first give running uploads and downloads 30 seconds to finish, see [Update](update.md).

To change something else, copy the file from `deploy/kube` to `site/kube`, for example `site/kube/worker.yaml`. `play.sh` then uses your copy and prints its name. An update does not change it, so compare it with the new file each time.

For a second instance on the same host, set another `PACKSTATION_NAME` in its `.env`. Otherwise it replaces the containers of the first one.

Podman 4 ignores the limits for the number of processes in these files, and allows 2048 for each container.

The two ways have different volumes. To change from one to the other, make a [backup](backup.md#backup) and [restore](backup.md#restore) it.

> [!WARNING]
> Do not start the files with `podman kube play` yourself. `play.sh` gives each pod its networks. With another network, ClamAV could reach the internet.
