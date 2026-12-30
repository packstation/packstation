#!/usr/bin/env bash
# Runs the tests that need PostgreSQL against a server in a container.
# To use another server, set PACKSTATION_TEST_DATABASE_URL to the URL of a superuser. Every test makes its own
# database there and removes it afterwards. The databases packstation_test_schema_*, which the tests copy, and their
# users stay.
# PART=1/2 runs the first half of the tests, PART=2/2 the second half.
set -euo pipefail
cd "$(dirname "$0")/.."

SERVER=$(scripts/image.sh postgres)
export PACKSTATION_ACCEPTANCE=all # a missing endpoint fails the acceptance tests, instead of skipping them

id=
out=$(mktemp -d)
trap '[ -z "$id" ] || podman rm -f -v -t 1 "$id" >/dev/null; rm -rf "$out"' EXIT
trap 'exit 1' TERM INT

if [ -z "${PACKSTATION_TEST_DATABASE_URL:-}" ]; then
  # Nothing has to survive, so do not wait for the disk.
  id=$(podman run -d -p 127.0.0.1::5432 --memory 1g --tmpfs /var/lib/postgresql/data:size=800m \
    -e POSTGRES_PASSWORD=only-for-tests "$SERVER" -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300)
  tries=0
  # Over TCP: while the image sets itself up, the server listens on its socket only.
  until podman exec "$id" pg_isready -q -h 127.0.0.1 -U postgres; do
    [ $((tries += 1)) -le 60 ] || { podman logs "$id" >&2; echo "PostgreSQL does not start" >&2; exit 1; }
    sleep 0.5
  done
  export PACKSTATION_TEST_DATABASE_URL="postgres://postgres:only-for-tests@$(podman port "$id" 5432/tcp)/postgres?sslmode=disable"
fi
if [ -n "${PKG:-}" ]; then
  # shellcheck disable=SC2086 # several packages
  ${GO:-go} test -count=1 -timeout=20m "$@" $PKG
  exit
fi

# The parts share all tests: each one takes every n-th package and every n-th test of the large packages.
part=${PART:-1/1}
[[ $part =~ ^([1-9])/([1-9])$ ]] && k=${BASH_REMATCH[1]} n=${BASH_REMATCH[2]} && [ "$k" -le "$n" ] || { echo "PART is for example 1/2, not $part" >&2; exit 2; }
for ((i = 1; i <= n && n > 1; i++)); do
  grep -qE "^ +- test-db PART=$i/$n\$" .github/workflows/on-demand.yml || { echo "on-demand.yml does not run PART=$i/$n" >&2; exit 1; }
done
# The lines of a list for this part. All parts together must have every line once.
mine() {
  local list i; list=$(cat)
  part_of() { awk -v k="$1" -v n="$n" 'NR % n == k % n' <<<"$list"; }
  [ "$(for ((i = 1; i <= n; i++)); do part_of "$i"; done | sort)" = "$(sort -u <<<"$list")" ] || { echo "the parts do not have every test once" >&2; return 1; }
  part_of "$k"
}

# These have the most tests, so they run in several processes at the same time.
large=(internal/server:4 internal/access:2 test/acceptance:2)
# Every package whose tests use such a database, also through another package. The slow ones come first, so that the
# parts share them.
all=$(${GO:-go} list -test -f '{{if .ForTest}}{{.ForTest}} {{join .Deps " "}}{{end}}' ./... |
  awk '/ [^ ]*\/internal\/database\/dbtest( |$)/ {sub(/^github\.com\/packstation\/packstation\//, "", $1); print $1}' | sort -u)
for p in "${large[@]%:*}"; do grep -qx "$p" <<<"$all" || { echo "$p has no tests with a database" >&2; exit 1; }; done
slow=$(printf '%s\n' internal/ui internal/release internal/cli internal/signin internal/attempts)
mapfile -t packages < <({ grep -xF "$slow" <<<"$all"; grep -vxF "$slow" <<<"$all"; } | grep -vxF "$(printf '%s\n' "${large[@]%:*}")" | mine | sed 's#^#./#')
[ ${#packages[@]} -gt 0 ] || { echo "found no packages" >&2; exit 1; }

# shellcheck disable=SC2046 # several packages
${GO:-go} test -c "$@" -o "$out/" $(printf './%s ' "${large[@]%:*}")
running=() titles=() logs=() wanted=()
for l in "${large[@]}"; do
  p=${l%:*} parts=${l#*:} bin=$out/${p##*/}.test
  # Benchmarks do not run in a test, everything else does.
  (cd "$p" && "$bin" -test.list .) | grep -E '^(Test|Fuzz|Example)' | mine >"$bin.names"
  for ((i = 0; i < parts; i++)); do
    names=$(awk -v i="$i" -v n="$parts" 'NR % n == i' "$bin.names" | paste -sd'|')
    [ -n "$names" ] || { echo "./$p has no tests for process $((i + 1)) of $parts" >&2; exit 1; }
    (cd "$p" && exec "$bin" -test.v -test.count=1 -test.timeout=20m -test.run "^($names)\$") >"$bin.$i" 2>&1 &
    running+=($!) titles+=("./$p, process $((i + 1)) of $parts") logs+=("$bin.$i") wanted+=("$names")
  done
done
failed=0
${GO:-go} test -count=1 -timeout=20m "$@" "${packages[@]}" | tee "$out/packages" || failed=1
# A package or a process that ran without its tests also ends without an error.
found=$(grep -E '^ok ' "$out/packages" | grep -vc 'no tests to run' || true)
[ "$found" = ${#packages[@]} ] || { echo "FAIL  $found of ${#packages[@]} packages have run their tests"; failed=1; }
for i in "${!running[@]}"; do
  result=ok
  wait "${running[i]}" || result=FAIL
  ran=$(sed -nE 's/^=== RUN +([^/ ]+)$/\1/p' "${logs[i]}" | sort)
  [ "$ran" = "$(tr '|' '\n' <<<"${wanted[i]}" | sort)" ] || { result=FAIL; echo "not all tests have run, or others:"; diff <(tr '|' '\n' <<<"${wanted[i]}" | sort) <(echo "$ran") || true; }
  [ $result = ok ] || { failed=1; grep -vE '^ *(=== |--- PASS|--- SKIP)' "${logs[i]}" || true; }
  echo "$result  ${titles[i]}, $(grep -c . <<<"$ran" || true) tests"
done
exit "$failed"
