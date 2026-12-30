#!/usr/bin/env bash
# Starts Packstation with podman kube play. See docs/compose.md.
#
#   ./play.sh central             start Central Packstation with its database and nginx, or start it again after a change
#   ./play.sh worker              the same for a worker with ClamAV
#   ./play.sh scanner             the same for a worker with your own scanner, see docs/custom-scanners.md
#   ./play.sh database            start only the database
#   ./play.sh run COMMAND...      run a command of packstation, for example: ./play.sh run init --admin-user ada
#   ./play.sh down                remove the containers of all parts. The volumes stay.
#
# The settings are in site/.env, see deploy/example: PACKSTATION_IMAGE, PACKSTATION_CENTRAL_URL for a worker, PACKSTATION_NAME as
# the start of all names (default: packstation), PLAY_CENTRAL_OPTIONS with more options of podman kube play for "central",
# PACKSTATION_SCANNER_NAME and PACKSTATION_SCANNER_IMAGE (see docs/custom-scanners.md), PACKSTATION_WORKER_PARALLEL and
# CLAMAV_MAX_SCAN_TIME (see docs/workers.md), and CLAMAV_MIRROR and SCANNER_CLAMAV_IMAGE (see docs/closed-networks.md).
set -euo pipefail
cd "$(dirname "$0")"
args= pull= # for "run" and "central"; the shell can have variables with these names

# One at a time: two would replace the pods of each other. The containers must not keep the lock.
exec 9<play.sh
flock -n 9 || { echo "waiting for another play.sh" >&2; flock 9; }
podman() { command podman "$@" 9<&-; }

setting() { # name, default. A variable of the shell comes before the file.
  local value=${!1:-}
  if [ -z "$value" ] && [ -e ../../site/.env ]; then
    value=$(sed -n "s/^$1=//p" ../../site/.env | tail -1)
    case $value in \"*\" | \'*\') value=${value:1:-1} ;; esac # as Compose does
  fi
  value=${value:-${2:-}}
  [ -n "$value" ] || [ $# = 2 ] || { echo "set $1 in site/.env" >&2; return 1; }
  printf '%s' "$value"
}
name=$(setting PACKSTATION_NAME packstation)
parallel=$(setting PACKSTATION_WORKER_PARALLEL 1)
[ "${1:-}" = down ] || [[ $parallel = [1-8] ]] || { echo "PACKSTATION_WORKER_PARALLEL has to be a number from 1 to 8" >&2; exit 1; }

# The images of others have their versions in one place, the Compose files.
image() { sed -n "s#^ *image: \(.*/$1:.*\)#\1#p" ../compose/compose.*.yaml | sort -u; }
scanner_clamav() { sed -n 's/^x-scanner-clamav:.*{SCANNER_CLAMAV_IMAGE:-\(.*\)}$/\1/p' ../compose/compose.worker.yaml; }

using() { [ -n "$pull" ] || echo "using your file $1" >&2; }

# Relative paths in the files start in this directory. With pull=1, it only gets the images.
# shellcheck disable=SC2016 # the files have the variables, not this script
play() { # file, options of podman kube play
  local yaml image='' url='' part value
  local file=$1.yaml
  [ ! -e "../../site/kube/$file" ] || { file=../../site/kube/$file && using "site/kube/$1.yaml"; }
  yaml=$(cat "$file")
  case $yaml in *'${PACKSTATION_IMAGE}'*) image=$(setting PACKSTATION_IMAGE) ;; esac
  case $yaml in *'${PACKSTATION_CENTRAL_URL}'*) url=$(setting PACKSTATION_CENTRAL_URL) ;; esac
  for part in PACKSTATION_SCANNER_NAME PACKSTATION_SCANNER_IMAGE; do
    case $yaml in *"\${$part}"*)
      value=$(setting "$part") # a line of its own: with && after it, a missing one would not end the script
      yaml=${yaml//"\${$part}"/"$value"} ;;
    esac
  done
  yaml=${yaml//'${PACKSTATION_NAME}'/"$name"}
  yaml=${yaml//'${PACKSTATION_IMAGE}'/"$image"}
  yaml=${yaml//'${PACKSTATION_CENTRAL_URL}'/"$url"}
  case $yaml in *'${SCANNER_CLAMAV_IMAGE}'*) yaml=${yaml//'${SCANNER_CLAMAV_IMAGE}'/"$(setting SCANNER_CLAMAV_IMAGE "$(scanner_clamav)")"} ;; esac
  yaml=${yaml//'${CLAMAV_MIRROR}'/"$(setting CLAMAV_MIRROR '')"}
  yaml=${yaml//'${CLAMAV_MAX_SCAN_TIME}'/"$(setting CLAMAV_MAX_SCAN_TIME '')"}
  yaml=${yaml//'${PACKSTATION_WORKER_PARALLEL}'/"$parallel"}
  yaml=${yaml//'${CLAMAV_MEMORY}'/"$((2 + 4 * parallel))Gi"} # see docs/workers.md
  yaml=${yaml//'${CLAMAV_CPUS}'/"$((parallel > 2 ? parallel : 2))"}
  case $1 in
    central) [ -e ../../site/secrets/central/proxy ] || yaml=$(sed /HTTPS_PROXY_FILE/d <<<"$yaml") ;;
    signatures) [ -e ../../site/secrets/updates/proxy ] || yaml=$(sed /HTTPS_PROXY_FILE/d <<<"$yaml") ;;
  esac
  [ "$1" != nginx ] || [ ! -e ../../site/nginx.conf ] || {
    yaml=${yaml/'path: ../nginx.conf'/'path: ../../site/nginx.conf'}
    using site/nginx.conf
  }
  for part in postgres nginx clamav; do yaml=${yaml//"\${${part^^}_IMAGE}"/"$(image "$part")"}; done
  if [ -n "$pull" ]; then
    for image in $(sed -n 's/^[- ]*image: *\([^ #]*\).*/\1/p' <<<"$yaml" | tr -d "\"'"); do
      podman image exists "$image" || podman pull --quiet "$image" >/dev/null
    done
    return
  fi
  if [ -n "$args" ]; then # one command of packstation, next to the pod that serves. can_run has checked these texts.
    yaml=$(sed '/^ *#/d' <<<"$yaml")
    yaml=${yaml/"name: $name-central"/"name: $name-run"}
    yaml=${yaml/'args: [serve]'/"args: [$args]"}
    yaml=${yaml/'restartPolicy: Always'/'restartPolicy: Never'}
    yaml=$(sed '/^ *ports:/d' <<<"$yaml")
  fi
  podman kube play --quiet --replace "${@:2}" - <<<"$yaml" >/dev/null
}

can_run() { # "run" replaces these texts. Without one of them, it could start the server instead of the command.
  local text yaml file=central.yaml
  [ ! -e "../../site/kube/$file" ] || file=../../site/kube/$file
  yaml=$(sed '/^ *#/d' "$file")
  yaml=${yaml//'${PACKSTATION_NAME}'/"$name"}
  for text in "name: $name-central" 'args: [serve]' 'restartPolicy: Always'; do
    # once in the file, and as a whole line
    [ "$(grep -cF "$text" <<<"$yaml") $(sed 's/^ *//' <<<"$yaml" | grep -cFx "$text")" = '1 1' ] ||
      { echo "${file#../../} needs the line \"$text\" exactly once, because play.sh run replaces it" >&2; return 1; }
  done
}

once() { # pod, file
  local status=0
  play "$2" --network none --start=false
  podman start --attach "$name-$1-packstation" || status=$?
  podman pod rm --force "$name-$1" >/dev/null
  return "$status"
}

database() {
  play database --network none
  local tries=0
  # While the image sets itself up, another process has the number 1.
  until podman exec "$name-database-postgres" sh -c 'pg_isready -q && [ "$(cat /proc/1/comm)" = postgres ]' 2>/dev/null; do
    [ $((tries += 1)) -le 120 ] || { echo "the database does not start, see: podman logs $name-database-postgres" >&2; return 1; }
    sleep 0.5
  done
}

nginx() {
  play nginx
  local tries=0
  until podman exec "$name-nginx-nginx" test -s /tmp/nginx.pid 2>/dev/null; do # it writes this file when its ports are open
    [ $((tries += 1)) -le 40 ] || {
      echo "nginx does not start: $(podman logs "$name-nginx-nginx" 2>&1 | grep -F '[emerg]' | grep -v 'still could not' | tail -1)" >&2
      return 1
    }
    sleep 0.5
  done
}

# Running uploads and downloads get 30 seconds to end, as on Kubernetes. Until then, everything that they need must stay:
# central, its network, which Podman would stop at the same time, and the database.
finish() {
  podman stop --ignore --time 30 "$name-nginx-nginx" >/dev/null
  podman stop --ignore --time 35 "$name-central-packstation" >/dev/null
}

# Nothing can go from one isolated network to another.
network() { podman network create --ignore --opt isolate=true "$1" >/dev/null; }
internal() { # A network that is there already keeps its settings, and could lead to the internet.
  podman network create --ignore --internal "$1" >/dev/null
  [ "$(podman network inspect "$1" --format '{{.Internal}}')" = true ] ||
    { echo "the network $1 is not internal: stop the containers that use it, run podman network rm $1, and try again" >&2; return 1; }
}

gate_networks() { # The gate is the only way from the workers to Central Packstation. Sets to_central.
  local url
  url=$(setting PACKSTATION_CENTRAL_URL)
  case $url in
    https://central:*) to_central=$name-central && internal "$to_central" ;;
    *) to_central=$name-worker && network "$to_central" ;;
  esac
  internal "$name-gate"
}
gate() { play gate --network "$to_central" --network "$name-gate:alias=gate"; }

case ${1:-} in
  central)
    network "$name-public" # for the identity provider, and for workers on other hosts
    internal "$name-central"  # for the gate of a worker on this host
    for file in database migrate central nginx; do pull=1 play "$file"; done # while the old containers still work
    finish
    trap 'podman pod start "$name-central" "$name-nginx" >/dev/null 2>&1 || true' EXIT # if the next steps fail, the old ones go on
    database
    once migrate migrate
    trap - EXIT
    read -ra options <<<"$(setting PLAY_CENTRAL_OPTIONS '')"
    play central --network "$name-public" --network "$name-central:alias=central" "${options[@]}"
    nginx
    ;;
  worker)
    gate_networks # all networks before the first pod: if one is wrong, nothing starts
    internal "$name-scan"
    network "$name-updates"
    play signatures --network "$name-updates"
    play clamav --network "$name-scan:alias=clamav"
    gate
    play worker --network "$name-gate" --network "$name-scan"
    ;;
  scanner)
    setting PACKSTATION_SCANNER_NAME >/dev/null
    setting PACKSTATION_SCANNER_IMAGE >/dev/null
    gate_networks
    internal "$name-scanner"
    gate
    play scanner --network "$name-scanner:alias=scanner"
    play scanner-worker --network "$name-gate" --network "$name-scanner"
    ;;
  database) database ;;
  run)
    [ $# -gt 1 ] || { echo "name a command, for example: ./play.sh run init --admin-user ada" >&2; exit 2; }
    case "$*" in *$'\n'*) echo "an argument cannot have a line break" >&2; exit 2 ;; esac
    can_run
    [ "$(podman pod inspect "$name-database" --format '{{.State}}' 2>/dev/null)" = Running ] || database
    once migrate migrate
    args=$(printf '%s\n' "${@:2}" | sed 's/[\\"]/\\&/g; s/.*/"&"/' | paste -sd, -)
    once run central
    ;;
  down)
    pods=("$name-nginx" "$name-worker" "$name-gate" "$name-clamav" "$name-signatures" "$name-scanner-worker" "$name-scanner" "$name-central" "$name-migrate" "$name-run")
    finish
    podman pod stop --ignore "${pods[@]}" >/dev/null
    podman pod stop --ignore "$name-database" >/dev/null
    podman pod rm --ignore "${pods[@]}" "$name-database" >/dev/null
    ;;
  *) sed -n '2,/^set/{/^set/d;s/^# \{0,1\}//p}' play.sh; exit 2 ;;
esac
