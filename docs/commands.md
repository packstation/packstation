# Commands

| | Compose | `podman kube play` | Kubernetes |
|---|---|---|---|
| Stop Packstation | `docker compose down` | `../deploy/kube/play.sh down` | `kubectl scale deployment/packstation --replicas 0` |
| Run a command of Packstation, such as `restored` | `docker compose run --rm central restored` | `../deploy/kube/play.sh run restored --yes` | `helm upgrade packstation charts/packstation -f values.yaml --set 'command={restored,--yes}'` |
| Start Packstation | `docker compose up -d` | `../deploy/kube/play.sh central` | `helm upgrade packstation charts/packstation -f values.yaml` |

`restored` and `block-user` are commands of the program `packstation`, which is in the image. The commands above run it in a container of its own. For the other commands in this guide, such as those for the database, see [Use podman kube play](podman.md).
