#!/usr/bin/env bash
set -Eeuo pipefail

compose_file="docker-compose.integration.yml"

if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
else
  compose=(docker-compose)
fi

cleanup() {
  "${compose[@]}" -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${compose[@]}" -f "$compose_file" up -d
for attempt in {1..30}; do
  if "${compose[@]}" -f "$compose_file" exec -T postgres pg_isready -U mark2 -d mark2_test >/dev/null 2>&1; then
    break
  fi
  if [[ "$attempt" == 30 ]]; then
    echo "PostgreSQL container did not become ready" >&2
    "${compose[@]}" -f "$compose_file" logs postgres >&2 || true
    exit 1
  fi
  sleep 2
done

MARK_PG_HOST=127.0.0.1 \
MARK_PG_PORT=5432 \
MARK_PG_USER=mark2 \
MARK_PG_PASSWORD=mark2_test_password \
MARK_PG_DATABASE=mark2_test \
npx tsx scripts/postgres-integration.ts
