#!/usr/bin/env bash
# Runs api-test.py against today's separate programs (hook-api twice, hook-worker, hook-migrate)
# instead of the image, to try the test out:
#
#   bash deploy/pods/api-test-today.sh [options of api-test.py]
#
# Needs Docker for a throwaway PostgreSQL, Rust and python3. Every port is a free one, and
# everything it starts is stopped and removed at the end, also after a failure.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin="${CARGO_TARGET_DIR:-target}/debug"
cargo build --locked --quiet -p silicon-hook --bins --example pod_neighbours

name="tos-hook-test-$$"
logs="$(mktemp -d)"
running=()
finish() {
  status=$?
  if [ "$status" -ne 0 ]; then
    for log in "$logs"/*.log; do echo "--- the end of $(basename "$log")"; tail -n 15 "$log"; done
  fi
  if [ "${#running[@]}" -gt 0 ]; then kill "${running[@]}" 2>/dev/null || true; fi
  docker rm --force --volumes "$name" >/dev/null 2>&1 || true
  rm -rf "$logs"
  exit "$status"
}
trap finish EXIT

read -r accounts ting control one two <<<"$(python3 - <<'PY'
import socket
free = [socket.create_server(("127.0.0.1", 0)) for _ in range(5)]
print(*[server.getsockname()[1] for server in free])
PY
)"

docker run --detach --name "$name" --publish 127.0.0.1::5432 --env POSTGRES_PASSWORD=made-up postgres:18-alpine >/dev/null
port="$(docker port "$name" 5432/tcp | head -n 1 | sed 's/.*://')"
psql() { docker exec --interactive "$name" psql --quiet --no-psqlrc --set=ON_ERROR_STOP=1 --username="$1" --dbname="$2" "${@:3}"; }
# The first start answers on the socket before the real one listens on TCP.
for _ in $(seq 60); do docker exec "$name" pg_isready --quiet --host=127.0.0.1 && break; sleep 1; done
psql postgres postgres <<'SQL'
CREATE ROLE hook_migrator LOGIN PASSWORD 'made-up' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE silicon_hook_api LOGIN PASSWORD 'made-up' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE silicon_hook_worker LOGIN PASSWORD 'made-up' NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE hook OWNER hook_migrator;
SQL

export POD_NEIGHBOURS_ACCOUNTS="127.0.0.1:$accounts" POD_NEIGHBOURS_TING="127.0.0.1:$ting" POD_NEIGHBOURS_CONTROL="127.0.0.1:$control"
set -a
eval "$("$bin/examples/pod_neighbours" --settings)"
HOOK_ENVIRONMENT=development
HOOK_LOG_FILTER=silicon_hook=info
SILICON_HOOK_BACKEND_URL=https://hook.example.test
HOOK_ENCRYPTION_KEYS=1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
HOOK_ENCRYPTION_CURRENT_VERSION=1
HOOK_CURSOR_SIGNING_KEY=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
HOOK_DATABASE_MAX_CONNECTIONS=5
HOOK_TRUSTED_PROXY_HOPS="${HOOK_TRUSTED_PROXY_HOPS:-1}"
HOOK_TING_POLL_MILLISECONDS="${HOOK_TING_POLL_MILLISECONDS:-250}"
set +a

HOOK_MIGRATOR_DATABASE_URL="postgres://hook_migrator:made-up@127.0.0.1:$port/hook" "$bin/hook-migrate"
psql hook_migrator hook --set=api_role=silicon_hook_api --set=worker_role=silicon_hook_worker <deploy/postgres/grant-runtime.sql

"$bin/examples/pod_neighbours" >"$logs/neighbours.log" 2>&1 & running+=("$!")
for copy in "$one" "$two"; do
  HOOK_BIND_ADDR="127.0.0.1:$copy" HOOK_DATABASE_URL="postgres://silicon_hook_api:made-up@127.0.0.1:$port/hook" \
    "$bin/hook-api" >"$logs/copy-$copy.log" 2>&1 & running+=("$!")
done
HOOK_DATABASE_URL="postgres://silicon_hook_worker:made-up@127.0.0.1:$port/hook" "$bin/hook-worker" >"$logs/worker.log" 2>&1 & running+=("$!")

python3 -I deploy/pods/api-test.py --copies "http://127.0.0.1:$one,http://127.0.0.1:$two" --control "http://127.0.0.1:$control" --without-proxies "$@"
