#!/usr/bin/env bash
# Run the explicit-schema sqlstore test through one PgBouncer backend shared
# by both tenant handles. Only the test ports on loopback are published.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/sqlstore"
postgres17=postgres:17-alpine@sha256:266d3c257594e195b309ae9d1805e54c788f1d7b375f56bf6c367aac6c917e7b
postgres18=postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
pooler=edoburu/pgbouncer:v1.26.1-p0@sha256:488422e38cff912895d0d65d8963fcd306e6ac589a724398b6eb8e294e94d624

# Docker's network ID makes the container names unique even on shared runners.
network=$(docker network create "oid4vcgo-tenant-tests-$$-$RANDOM")
pg="oid4vcgo-pg-${network:0:12}"
pool="oid4vcgo-pool-${network:0:12}"
cleanup() {
  docker rm -fv "$pool" "$pg" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null
}
trap cleanup EXIT

for database in "$postgres17" "$postgres18"; do
  docker run -d --name "$pg" --network "$network" --network-alias db \
    -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=test "$database" >/dev/null
  docker run -d --name "$pool" --network "$network" --network-alias pool \
    -p 127.0.0.1::5432 -e DB_HOST=db -e DB_USER=postgres -e DB_PASSWORD=test \
    -e DB_NAME=postgres -e AUTH_TYPE=scram-sha-256 -e POOL_MODE=transaction \
    -e DEFAULT_POOL_SIZE=1 "$pooler" >/dev/null

  # Wait for an authenticated query through the pool, including startup of
  # PostgreSQL's final TCP listener after initdb.
  for ((attempt=1; ; attempt++)); do
    if docker exec -e PGPASSWORD=test "$pg" psql -h pool -U postgres -d postgres \
        -Atqc 'SELECT 1' >/dev/null 2>&1; then
      break
    fi
    if (( attempt >= 60 )); then
      docker logs "$pg" >&2
      docker logs "$pool" >&2
      exit 1
    fi
    sleep 1
  done
  direct_endpoint=$(docker port "$pg" 5432/tcp)
  pool_endpoint=$(docker port "$pool" 5432/tcp)
  echo "Testing $database through PgBouncer 1.26.1"
  SQLSTORE_POSTGRES_DSN="postgres://postgres:test@$direct_endpoint/postgres?sslmode=disable" \
  SQLSTORE_PGBOUNCER_DSN="postgres://postgres:test@$pool_endpoint/postgres?sslmode=disable&default_query_exec_mode=exec" \
    go test -race -count=1 -v -run '^TestPostgresTenantSchema$' ./...
  docker rm -fv "$pool" "$pg" >/dev/null
done
