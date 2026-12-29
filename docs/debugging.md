# Debugging

Start with the log and the health checks. If they aren't enough, open a shell next to the running container.

## Check without a shell

| Check | Shows |
|---|---|
| `docker compose -f compose.central.yaml logs --tail 50 central` | The log. With `podman kube play`: `podman logs --tail 50 packstation-central-packstation` |
| `curl -i https://packstation.example.org/readyz` | `204` when Packstation can reach the database and both stores, otherwise `503`. See [Configuration](configuration.md#health-checks). |
| [Metrics](monitoring.md) | The length of the queue, failed jobs, workers without contact, certificates that expire soon |

If the container stops at once, use the log. A shell needs a running container.

## Open a shell

The Packstation image has no shell. Start a second container with [BusyBox](https://busybox.net) next to it. The running container isn't changed or restarted.

> [!WARNING]
> The shell can read and change everything that Packstation can: files in quarantine, environment variables, keys and secrets. Only administrators of the host should be able to do this. Close the shell when you are done.

1. **Set the image:**

    ```bash
    BUSYBOX=docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
    ```

2. **Start the shell.** With Docker Compose:

    ```bash
    docker run --rm -it --user 65532:65532 --network container:packstation-central-1 --pid container:packstation-central-1 "$BUSYBOX"
    ```

    With `podman kube play`:

    ```bash
    podman run --rm -it --user 65532:65532 --pod packstation-central --pid container:packstation-central-packstation "$BUSYBOX"
    ```

    For a worker or the gate, use the name of that container. `65532` is the user of Packstation. From this container, other users can't read its files, not even `root`.

3. **Look around:**

    | Command | Shows |
    |---|---|
    | `ps` | The running processes. Packstation has the ID `1`. |
    | `ls -l /proc/1/root/var/lib/packstation` | Its files |
    | `tr '\0' '\n' < /proc/1/environ` | Its environment variables |
    | `nc -z -w 3 sso.example.org 443 && echo ok` | `ok` if it can reach this host and port |

4. **Close it** with `exit`. `--rm` removes the container.

## Kubernetes

```bash
kubectl debug -it POD --image="$BUSYBOX" --target=packstation --profile=restricted
```

`--target` is the name of the container in the pod. The commands in the shell are the same.

Kubernetes records the commands and their output in the logs of the debug container. Do not print secrets, and note that environment variables can contain some.

The pod needs `runAsUser: 65532` and `runAsGroup: 65532` in its own `securityContext`, not only in the one of the container. Otherwise, the shell doesn't start.

After `exit`, the stopped debug container stays in the pod. Kubernetes can't remove it. To get rid of it, replace the pod, which restarts Packstation:

```bash
kubectl delete pod POD
```
