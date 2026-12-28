# shellcheck shell=bash disable=SC2154 # test-compose.sh runs this and sets the variables
# Two workers on other hosts.

database=$(c ps -q database)
sql() { "$ENGINE" exec "$database" psql -At packstation -c "$1"; }
wait_for() { # seconds, what, a command that succeeds then
  local end=$((SECONDS + $1))
  until "${@:3}"; do
    [ $SECONDS -lt $end ] || fail "waited too long: $2"
    sleep 0.2
  done
}
is() { [ "$(sql "SELECT count(*) FROM jobs WHERE $1")" = "$2" ]; } # condition for scans, how many there are
logs() { w "$1" logs worker 2>&1 | grep "$2" >/dev/null; } # with -q, grep stops early, and then the logs fail
upload() { # name, file
  local token id
  token=$(token uma)
  id=$(curl -fsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' "$url/api/v1/submissions" -d "{\"filename\": \"$1\"}" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
  curl -fsS -o /dev/null -X PUT -H "Authorization: Bearer $token" -H 'Content-Type: application/octet-stream' -T "$2" "$url/api/v1/submissions/$id/content"
}
scanned() { # start of the names; prints every file, its results and who made them
  sql "SELECT string_agg(concat_ws(' ', filename, results, name), ', ' ORDER BY filename) FROM (
    SELECT s.filename, count(e.id) AS results, string_agg(c.name, '+') AS name
    FROM submissions s JOIN jobs j ON j.submission_id = s.id LEFT JOIN evidence e ON e.job_id = j.id LEFT JOIN components c ON c.id = j.holder
    WHERE s.filename LIKE '$1%' GROUP BY s.id) f"
}
running() { "$ENGINE" inspect "$(c ps -q main)" --format '{{.Id}} {{.State.StartedAt}}'; }

before=$(running)
(while sleep 0.5; do curl -fs -m 5 -o /dev/null "$url/readyz" || date +%T; done >"$dir/away") &
watcher=$!

# The workers are on the host of the main instance here. With Podman 5, they reach it only through a name of its own.
probe() { "$ENGINE" run --rm --entrypoint sh "$("$ENGINE" inspect "$(c ps -q nginx)" --format '{{.Image}}')" -c "$1"; }
main_name=$host
main_address=$host
if ! probe "nc -z -w 3 $host $worker_port"; then
  main_name=host.containers.internal
  main_address=$(probe "awk '/host.containers.internal/ {print \$1; exit}' /etc/hosts")
fi
echo "      the workers use the address $main_name ($main_address)"

# What the guide tells to do on the host of a worker, in the directory compose
ids=()
for n in 1 2; do
  mkdir "$dir/host-$n"
  cp -r "$root/deploy" "$dir/host-$n/deploy"
  cd "$dir/host-$n/deploy/compose"
  cat >.env <<TEXT
PACKSTATION_IMAGE=$IMAGE
PACKSTATION_WORKER_URL=https://$main_name:$worker_port
COMPOSE_PROJECT_NAME=$name-worker-$n
TEXT
  mkdir -m 700 secrets
  read -r id join <<<"$(register "scanner-$n")"
  ids+=("$id")
  install -m 644 /dev/stdin secrets/join-token <<<"$join"
  # For the test: only the new signatures, which take a third of the memory, and no downloads
  cat >test-worker.yaml <<'TEXT'
services:
  signatures:
    entrypoint: [sh, -c, "rm -f /var/lib/clamav/main* && cp /etc/clamav/packstation.* /var/lib/clamav/ && exec sleep infinity"]
    stop_signal: SIGKILL
TEXT
  workers="$workers $n"
  w "$n" up -d
done
for n in 1 2; do
  wait_for 120 "the scanner of worker $n works" logs "$n" 'the scanner works'
done
[ -n "$("$ENGINE" ps -q --filter "label=com.docker.compose.project=$name-worker-2")" ] || fail "the second worker is not a project of its own"
scan
echo "ok    workers on their own scan files"

# Each target that it cannot reach has one next to it that it can, or a mistake here would look like a locked network.
reach() { # service, host, port. The image of the worker has no program for this.
  "$ENGINE" run --rm --network "container:$(w 1 ps -q "$1")" --entrypoint nc "$clamav_image" -z -w 2 "$2" "$3" >/dev/null 2>&1
}
clamav_image=$("$ENGINE" inspect "$(w 1 ps -q clamav)" --format '{{.Image}}')
main_public=$("$ENGINE" inspect "$(c ps -q main)" --format "{{(index .NetworkSettings.Networks \"${name}_public\").IPAddress}}")
[ -n "$main_public" ] || fail "main has no address"
reach worker "$main_address" "$worker_port" || fail "the worker cannot reach the main instance"
reach worker clamav 3310 || fail "the worker cannot reach ClamAV"
reach signatures database.clamav.net 443 || fail "the updates cannot reach the servers with the signatures"
for target in "$main_address 5432" "$main_public 5432" "database 5432" "main 9443"; do
  # shellcheck disable=SC2086 # host and port
  ! reach worker $target || fail "the worker can reach $target"
done
for target in "$main_address $worker_port" "$main_public 9443" "1.1.1.1 443"; do
  # shellcheck disable=SC2086
  ! reach clamav $target || fail "ClamAV can reach $target"
done
outside_names "$(w 1 ps -q signatures)" "$(w 1 ps -q clamav)" "$name-worker-1_scan"
[ "$("$ENGINE" inspect "$(c ps -q database)" --format '{{.HostConfig.NetworkMode}}')" = none ] || fail "the database has a network"
for s in worker clamav signatures; do
  "$ENGINE" inspect "$(w 1 ps -q "$s")" --format '{{range .Mounts}}{{println .Name .Source}}{{end}}' >"$dir/out"
  ! grep -E "${name}_|$dir/deploy/" "$dir/out" || fail "$s has files of the main instance"
done
echo "ok    a worker reaches the main instance, but no database and no files of it"

# Uploads a file, and pauses the ClamAV of the first worker during its scan. A worker asks ClamAV before each scan, so the
# scan has to begin first, and it takes only about two seconds. The database itself waits for it, because a new connection
# for each look is too slow.
first="status = 'running' AND holder = '${ids[0]}'"
hold() { # name of the file
  local waiting
  (echo "$1" && yes 'nothing to see here' | head -c 200M) >"$dir/slow" || true # ClamAV remembers what it has scanned
  sql "DO \$\$ BEGIN
    FOR i IN 1..6000 LOOP
      IF EXISTS (SELECT FROM jobs WHERE $first) THEN RETURN; END IF;
      PERFORM pg_sleep(0.01);
    END LOOP;
    RAISE 'waited too long';
  END \$\$" >/dev/null &
  waiting=$!
  upload "$1" "$dir/slow"
  wait "$waiting" || fail "the first worker does not take the scan of $1"
  paused=$(w 1 ps -q clamav)
  "$ENGINE" pause "$paused" >/dev/null
  is "$first" 1 || fail "the scan of $1 was over before ClamAV was paused"
}
go_on() { "$ENGINE" unpause "$paused" >/dev/null && paused=; }

echo 'nothing to see here' >"$dir/quick"
w 2 stop worker
hold both-1
w 2 start worker
for n in 2 3 4; do upload "both-$n" "$dir/quick"; done
wait_for 60 "the second worker does the others" is "status = 'finished' AND holder = '${ids[1]}' AND submission_id IN (SELECT id FROM submissions WHERE filename LIKE 'both-%')" 3
is "$first" 1 || fail "the workers have not scanned at the same time"
go_on
wait_for 60 "all files are scanned" is "status IN ('waiting', 'running')" 0
found=$(scanned both-)
[ "$found" = "both-1 1 scanner-1, both-2 1 scanner-2, both-3 1 scanner-2, both-4 1 scanner-2" ] || fail "the files, their results and the workers: $found"
echo "ok    two workers scan at the same time, and each file has one result"

w 2 stop worker
w 1 restart worker
hold stopped
w 1 stop worker
go_on
is "status = 'waiting' AND returned = 1 AND attempts = 1" 1 || fail "the scan was not given back"
w 2 start worker
wait_for 60 "the second worker does the scan" is "status IN ('waiting', 'running')" 0
found=$(scanned stopped)
[ "$found" = "stopped 1 scanner-2" ] || fail "the file, its results and the worker: $found"
echo "ok    another worker does the scan of one that stops"

w 2 stop worker
w 1 start worker
scan clean
echo "ok    a worker goes on after a restart"

curl -fsS -o /dev/null -X DELETE -H "Authorization: Bearer $(token ada)" "$url/api/v1/components/${ids[0]}"
wait_for 30 "the removed worker is refused" logs 1 'not registered any more'
read -r _ join <<<"$(register scanner-3)"
cd "$dir/host-1/deploy/compose"
echo "$join" >secrets/join-token
w 1 restart worker
scan
echo "ok    a new worker replaces a removed one"

[ "$(running)" = "$before" ] || fail "the main instance was started again"
[ ! -s "$dir/away" ] || fail "the main instance did not answer at $(tr '\n' ' ' <"$dir/away")"
echo "ok    the main instance kept running and answered all the time"
