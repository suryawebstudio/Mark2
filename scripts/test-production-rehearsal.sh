#!/usr/bin/env bash
set -Eeuo pipefail

compose_file="docker-compose.release-rehearsal.yml"
image="mark2:release-rehearsal"
cookies="$(mktemp "${TMPDIR:-/tmp}/mark2-rehearsal-cookies.XXXXXX")"
register_response="$(mktemp "${TMPDIR:-/tmp}/mark2-rehearsal-register.XXXXXX")"
trap 'rm -f "$cookies" "$register_response"; "${compose[@]}" -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true' EXIT

if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
else
  compose=(docker-compose)
fi

assert_status() {
  local expected="$1"
  shift
  local actual
  actual="$("$@")"
  [[ "$actual" == "$expected" ]] || { echo "Expected HTTP $expected, got $actual" >&2; exit 1; }
}

wait_ready() {
  for attempt in {1..60}; do
    if curl -fsS http://127.0.0.1:54000/health/ready >/tmp/mark2-rehearsal-ready.json 2>/dev/null; then
      grep -q '"status":"ready"' /tmp/mark2-rehearsal-ready.json
      grep -q '"postgres":true' /tmp/mark2-rehearsal-ready.json
      grep -q '"redis":true' /tmp/mark2-rehearsal-ready.json
      return 0
    fi
    sleep 1
  done
  echo "MARK API did not become ready" >&2
  "${compose[@]}" -f "$compose_file" logs api postgres redis >&2 || true
  exit 1
}

echo "MARK production deployment rehearsal"
echo "Building image: $image"
docker build --network host --pull --tag "$image" .
"${compose[@]}" -f "$compose_file" up -d
wait_ready

echo "Checking liveness and Prometheus metrics"
assert_status 200 curl -sS -o /tmp/mark2-rehearsal-live.json -w '%{http_code}' http://127.0.0.1:54000/health/live
assert_status 200 curl -sS -o /tmp/mark2-rehearsal-metrics.txt -w '%{http_code}' http://127.0.0.1:54000/metrics
grep -q 'mark_api_process_uptime_seconds' /tmp/mark2-rehearsal-metrics.txt

echo "Registering a production-mode user"
register_status="$(curl -sS -c "$cookies" -H 'Content-Type: application/json' \
  -d '{"email":"rehearsal@example.test","password":"correct horse battery staple"}' \
  -o "$register_response" -w '%{http_code}' http://127.0.0.1:54000/v1/auth/register)"
[[ "$register_status" == "200" ]] || { cat "$register_response"; exit 1; }
grep -q 'rehearsal@example.test' "$register_response"

access_token="$(awk '$6 == "access_token" { print $7 }' "$cookies")"
csrf_token="$(awk '$6 == "csrf_token" { print $7 }' "$cookies")"
[[ -n "$access_token" && -n "$csrf_token" ]] || { echo "Expected access and CSRF cookies" >&2; cat "$cookies"; exit 1; }
auth_cookie="access_token=$access_token; csrf_token=$csrf_token"

echo "Checking authenticated session and CSRF enforcement"
assert_status 200 curl -sS -H "Cookie: $auth_cookie" -o /tmp/mark2-rehearsal-session.json -w '%{http_code}' http://127.0.0.1:54000/v1/auth/session
assert_status 403 curl -sS -H "Cookie: $auth_cookie" -X POST -o /tmp/mark2-rehearsal-csrf.json -w '%{http_code}' http://127.0.0.1:54000/v1/auth/logout
assert_status 200 curl -sS -H "Cookie: $auth_cookie" -H "X-CSRF-Token: $csrf_token" -X POST -o /tmp/mark2-rehearsal-logout.json -w '%{http_code}' http://127.0.0.1:54000/v1/auth/logout

# Re-register to leave a durable row, then restart the API and prove PostgreSQL-backed state survives.
curl -fsS -c "$cookies" -H 'Content-Type: application/json' \
  -d '{"email":"rehearsal-persist@example.test","password":"correct horse battery staple"}' \
  -o /tmp/mark2-rehearsal-persist.json http://127.0.0.1:54000/v1/auth/register
access_token="$(awk '$6 == "access_token" { print $7 }' "$cookies")"
csrf_token="$(awk '$6 == "csrf_token" { print $7 }' "$cookies")"
auth_cookie="access_token=$access_token; csrf_token=$csrf_token"

"${compose[@]}" -f "$compose_file" restart api >/dev/null
wait_ready
assert_status 200 curl -sS -H "Cookie: $auth_cookie" -o /tmp/mark2-rehearsal-session-after-restart.json -w '%{http_code}' http://127.0.0.1:54000/v1/auth/session
grep -Eq '"userId":"[^"]+"' /tmp/mark2-rehearsal-session-after-restart.json
grep -Eq '"expiresAt":"[^"]+"' /tmp/mark2-rehearsal-session-after-restart.json

# Verify SIGTERM is handled by the API and the service can be brought back.
"${compose[@]}" -f "$compose_file" stop -t 10 api >/dev/null
"${compose[@]}" -f "$compose_file" logs api | grep -q 'received SIGTERM; draining HTTP connections'
"${compose[@]}" -f "$compose_file" start api >/dev/null
wait_ready

schema_version="$("${compose[@]}" -f "$compose_file" exec -T postgres psql -h 127.0.0.1 -p 55432 -U mark2 -d mark2_release -At -c 'SELECT MAX(version) FROM schema_migrations;')"
users="$("${compose[@]}" -f "$compose_file" exec -T postgres psql -h 127.0.0.1 -p 55432 -U mark2 -d mark2_release -At -c 'SELECT COUNT(*) FROM users;')"
[[ "$schema_version" == "14" ]] || { echo "Expected schema version 14, got $schema_version" >&2; exit 1; }
[[ "$users" == "2" ]] || { echo "Expected 2 persisted users, got $users" >&2; exit 1; }

echo "Deployment rehearsal passed: readiness, migrations, auth, CSRF, metrics, persistence, SIGTERM drain, and restart recovery"
