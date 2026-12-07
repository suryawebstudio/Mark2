#!/usr/bin/env bash
set -Eeuo pipefail

compose_file="docker-compose.integration.yml"
backup_file="$(mktemp "${TMPDIR:-/tmp}/mark2-postgres-backup.XXXXXX.dump")"
started_at="$(date +%s)"

if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
else
  compose=(docker-compose)
fi

cleanup() {
  rm -f "$backup_file"
  "${compose[@]}" -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

sql() {
  "${compose[@]}" -f "$compose_file" exec -T postgres \
    psql -v ON_ERROR_STOP=1 -U mark2 -d mark2_test -At -c "$1"
}

postgres_sql() {
  "${compose[@]}" -f "$compose_file" exec -T postgres \
    psql -v ON_ERROR_STOP=1 -U mark2 -d postgres -At -c "$1"
}

echo "MARK PostgreSQL backup/restore disaster-recovery test"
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

# Create representative production-shaped rows using the existing persistence suite.
MARK_PG_HOST=127.0.0.1 \
MARK_PG_PORT=5432 \
MARK_PG_USER=mark2 \
MARK_PG_PASSWORD=mark2_test_password \
MARK_PG_DATABASE=mark2_test \
npx tsx scripts/postgres-integration.ts >/tmp/mark2-postgres-fixture.log

# Take a compressed custom-format logical backup using the container's pg_dump.
"${compose[@]}" -f "$compose_file" exec -T postgres \
  pg_dump -U mark2 -d mark2_test --format=custom --no-owner --no-privileges > "$backup_file"
backup_bytes="$(wc -c < "$backup_file")"
if [[ "$backup_bytes" -le 0 ]]; then
  echo "Backup file is empty" >&2
  exit 1
fi
echo "Backup created: ${backup_bytes} bytes"

# Destroy the database and recreate it, proving the restore is not reading the live data.
postgres_sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'mark2_test' AND pid <> pg_backend_pid();" >/dev/null
postgres_sql "DROP DATABASE mark2_test;"
postgres_sql "CREATE DATABASE mark2_test OWNER mark2;"

# Restore into the clean database and fail on the first restore error.
"${compose[@]}" -f "$compose_file" exec -T postgres \
  pg_restore -U mark2 -d mark2_test --exit-on-error --no-owner --no-privileges < "$backup_file"

schema_version="$(sql "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")"
users="$(sql "SELECT COUNT(*) FROM users;")"
accounts="$(sql "SELECT COUNT(*) FROM accounts;")"
approvals="$(sql "SELECT COUNT(*) FROM approval_requests;")"
conversations="$(sql "SELECT COUNT(*) FROM conversations;")"
tasks="$(sql "SELECT COUNT(*) FROM tasks;")"
devices="$(sql "SELECT COUNT(*) FROM connected_devices;")"
commands="$(sql "SELECT COUNT(*) FROM connected_commands;")"

[[ "$schema_version" == "14" ]] || { echo "Expected schema version 14, got $schema_version" >&2; exit 1; }
[[ "$users" == "2" ]] || { echo "Expected 2 users, got $users" >&2; exit 1; }
[[ "$accounts" == "2" ]] || { echo "Expected 2 accounts, got $accounts" >&2; exit 1; }
[[ "$approvals" == "1" ]] || { echo "Expected 1 approval, got $approvals" >&2; exit 1; }
[[ "$conversations" == "1" ]] || { echo "Expected 1 conversation, got $conversations" >&2; exit 1; }
[[ "$tasks" == "1" ]] || { echo "Expected 1 task, got $tasks" >&2; exit 1; }
[[ "$devices" == "1" ]] || { echo "Expected 1 connected device, got $devices" >&2; exit 1; }
[[ "$commands" == "1" ]] || { echo "Expected 1 connected command, got $commands" >&2; exit 1; }

finished_at="$(date +%s)"
restore_seconds=$((finished_at - started_at))
echo "Restored schema version: $schema_version"
echo "Restored row counts: users=$users accounts=$accounts approvals=$approvals conversations=$conversations tasks=$tasks devices=$devices commands=$commands"
echo "Backup/restore elapsed time: ${restore_seconds}s"
echo "BACKUP AND RESTORE TEST PASSED"
