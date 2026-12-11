# MARK Production Operations

## Overview

This document covers production deployment, configuration, backup, and operational procedures for the MARK personal AI operating system.

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `NODE_ENV` | No | `development` | `production` enables secure defaults |
| `PORT` | No | `4000` | API server port |
| `MARK_CORS_ORIGINS` | Production | — | Comma-separated HTTPS browser origins; wildcards are rejected |
| `DATABASE_URL` | Production | — | PostgreSQL connection string; production startup fails without it |
| `REDIS_URL` | Production | — | Redis connection string; production startup fails without it |
| `SESSION_SECRET` | Yes | — | Secret for signing session tokens |
| `CSRF_SECRET` | Yes | — | Secret for CSRF token signing |
| `BCRYPT_ROUNDS` | No | `12` | Password hashing cost factor |
| `RATE_LIMIT_WINDOW_MS` | No | `60000` | Rate limit window in ms |
| `RATE_LIMIT_MAX` | No | `100` | Max requests per window per IP |
| `MODEL_GATEWAY_PROVIDER` | No | `mock` | `mock` or `gemini` (other provider adapters are not implemented) |
| `MODEL_GATEWAY_MODEL` | No | `gemini-3.5-flash-lite` | Gemini model name used for conversation replies |
| `MODEL_GATEWAY_API_KEY` | Gemini | — | Gemini API key; store as a Render secret and never expose it to the browser |
| `MODEL_GATEWAY_RATE_LIMIT_PER_MINUTE` | No | `60` | Model gateway requests per minute per account |
| `RESEND_API_KEY` | Password reset | — | Resend API key; without it the forgot-password endpoint is disabled |
| `AUTH_EMAIL_FROM` | Password reset | — | Verified sender address used for password-reset messages |
| `MARK_WEB_URL` | Password reset | — | Public frontend origin for reset links; set to `https://mark.suryawebstudio.in` in production |
| `AUDIT_MAX_EVENTS` | No | `10000` | Max in-memory audit events |
| `OBSERVABILITY_MAX_POINTS` | No | `10000` | Max in-memory metrics |
| `OBSERVABILITY_MAX_LOGS` | No | `10000` | Max in-memory log entries |

### Security Defaults (Production)

When `NODE_ENV=production`:

- Startup fails fast unless `MARK_CORS_ORIGINS` contains one or more HTTPS origins.
- Startup fails fast unless `SESSION_SECRET` and `CSRF_SECRET` are at least 32 characters.
- Startup fails fast unless `DATABASE_URL` and `REDIS_URL` are configured. Production never silently falls back to in-memory persistence, sessions, or rate limits.
- Pending PostgreSQL migrations are applied before the HTTP listener accepts traffic. A failed migration prevents startup.
- `/health/live` reports process liveness only. `/health/ready` verifies PostgreSQL and Redis and returns HTTP 503 until both are reachable.
- SIGTERM and SIGINT stop accepting new HTTP connections, drain existing connections, and close Redis/PostgreSQL pools.
- Startup fails fast when a non-`mock` model provider has no API key.
- Password-reset email is available only when both `RESEND_API_KEY` and `AUTH_EMAIL_FROM` are set. Production also requires `MARK_WEB_URL` to be explicitly set to an HTTPS frontend URL.
- All cookies are `Secure`, `HttpOnly`, `SameSite=Strict`
- CSRF tokens are required on all state-changing requests
- Session tokens have shorter TTL
- Rate limits are enforced per account and per IP
- Model gateway defaults to `mock` mode — Gemini requires `MODEL_GATEWAY_PROVIDER=gemini` and `MODEL_GATEWAY_API_KEY`
- Emergency stop is always available and cannot be disabled by AI
- All write operations are idempotent where provider semantics allow
- Audit logs are append-only and redact sensitive fields (passwords, tokens, secrets)

## Database

### PostgreSQL

MARK supports dual-mode operation:
- **With PostgreSQL**: All persistent state (users, sessions, tasks, audit events, tool executions, analytics, model gateway calls, side effects) is stored in PostgreSQL.
- **Without PostgreSQL**: In-memory Maps are used. Data is lost on restart. Suitable for development and testing only.

Migrations are in `packages/database/migrations/` and must be applied in order:

```
001_initial_schema.sql
002_knowledge_rag_tables.sql
003_routines_and_approvals.sql
004_orchestrator_tables.sql
005_analytics_connected_vision.sql
006_integrations.sql
007_cache_observability_policy_storage_tools.sql
008_idempotency_columns.sql
009_emergency_stop_state.sql
010_model_gateway.sql
011_side_effects.sql
012_approval_binding_columns.sql
013_routine_schedules.sql
014_connected_device_lock_causes.sql
015_password_reset_tokens.sql
```

### Redis

Redis is used for distributed caching and rate limiting when configured. Without Redis, in-memory Maps are used (single-instance only). Production requires Redis.

Use a managed PostgreSQL instance with encrypted connections, automated backups, point-in-time recovery, and a least-privilege application role. Use a managed Redis deployment with authentication, TLS where supported, and high-availability failover. External load balancers should route traffic only to instances returning HTTP 200 from `/health/ready`.

## Backup

### Database Backups

Regular PostgreSQL backups are required for production:

```bash
# Full backup
pg_dump $DATABASE_URL > backup_$(date +%F).sql

# Schema-only backup
pg_dump --schema-only $DATABASE_URL > schema_$(date +%F).sql
```

### What to Back Up

- All PostgreSQL data (users, sessions, tasks, audit events, side effects, analytics, model gateway calls, connected devices)
- Uploaded documents (if using S3 or filesystem storage)
- Configuration files (environment variables, secrets)

### Backup Schedule

- Full backup: Daily
- Incremental: Hourly (via WAL archiving)
- Retention: 30 days minimum

### Recovery Objectives

- **RPO target: 1 hour maximum.** Hourly WAL/incremental protection is the minimum production schedule; reduce the interval for workloads that cannot tolerate one hour of data loss.
- **RTO target: 60 minutes maximum.** This covers provisioning a replacement PostgreSQL instance, restoring the latest valid backup, validating schema and critical row counts, and returning the API to service.
- Redis is treated as rebuildable cache/rate-limit state. PostgreSQL is the authoritative store for user, session, authorization, task, audit, device, and business data.

The RPO/RTO targets are service objectives, not guarantees. Record backup age, restore duration, validation results, and operator identity for every recovery exercise.

### Restore

```bash
# Plain SQL backup
psql "$DATABASE_URL" < backup_2026-01-15.sql

# Custom-format backup
pg_restore --exit-on-error --no-owner --no-privileges \
  --dbname="$DATABASE_URL" backup_2026-01-15.dump
```

Restore procedure:

1. Stop or drain API traffic and provision an empty PostgreSQL database with the MARK application role.
2. Restore the latest verified backup into the empty database. Do not restore over a live production database without an approved change window.
3. Run `SELECT MAX(version) FROM schema_migrations` and verify critical row counts for users, accounts, sessions, approvals, tasks, devices, commands, and audit events.
4. Verify tenant-sensitive records remain associated with their original `account_id` values and that no cross-account rows were introduced.
5. Point `DATABASE_URL` at the restored database, verify `GET /health/ready` returns HTTP 200, and run authenticated smoke tests before reopening traffic.
6. Record the backup identifier, restore start/end times, validation output, and any data-loss estimate.

The repository includes a destructive, isolated validation that creates representative rows, takes a compressed logical backup, drops and recreates the database, restores it, and verifies schema version and tenant-bearing row counts:

```bash
npm run test:postgres:backup-restore
```

The test uses the PostgreSQL 16 integration container and does not touch a developer or production database. The latest local run completed in 8 seconds and restored migration version 14 with 2 users, 2 accounts, 1 approval, 1 conversation, 1 task, 1 device, and 1 command.

## Audit

### Audit Event Log

All security-relevant operations are audited:
- Authentication (login, logout, session revoke)
- Authorization (policy decisions, denials)
- Tool executions (success, failure, input/output redacted)
- Side effects (execute, cancel, compensate)
- Emergency stop (activate, clear)
- Device operations (register, command, emergency stop)

Audit events are redacted to remove sensitive fields (passwords, tokens, API keys, secrets) before storage.

### Audit Retention

- In-memory: Max 10,000 events (configurable via `AUDIT_MAX_EVENTS`)
- PostgreSQL: No automatic cleanup — implement retention policy per compliance requirements

## Emergency Stop

The emergency stop kill switch is always available:
- `POST /v1/emergency-stop/activate` — activates emergency stop (blocks all writes)
- `POST /v1/emergency-stop/clear` — clears emergency stop (requires auth)
- `GET /v1/emergency-stop/status` — check current state

When active:
- All tool executions are blocked
- All side effects are blocked
- All device commands are blocked
- AI cannot disable emergency stop

## Monitoring & Observability

### Health Checks

Unauthenticated process probes:

- `GET /health/live` — process is running.
- `GET /health/ready` — PostgreSQL and Redis are reachable and the API accepts traffic; returns HTTP 503 otherwise.

`GET /v1/observability/health` — service health status

### Alerts

`GET /v1/observability/alerts` — active alerts
`POST /v1/observability/alerts` — trigger alert

### Metrics

`GET /v1/observability/metrics` — recorded metrics

`GET /metrics` — Prometheus-compatible process and HTTP metrics. This endpoint contains no request bodies, cookies, authorization headers, user IDs, account IDs, or model content. Restrict it to the monitoring network at the ingress/load-balancer layer.

The API exports request counters and duration totals labelled only by HTTP method, normalized route, and status class. Scrape `/metrics` at least every 30 seconds and alert on:

- Readiness failures or missing scrape data.
- Sustained HTTP 5xx responses.
- Increasing request duration.
- Authentication/authorization denial spikes from application logs and existing observability metrics.

### Structured logs

The API writes one JSON object per line to stdout/stderr. Request events include `timestamp`, `level`, `service`, `message`, `requestId`, `method`, normalized `route`, `statusCode`, and `durationMs`. The client-provided `X-Request-ID` is accepted only when it matches a bounded safe-character pattern; otherwise MARK generates a UUID and returns it in the response header. Request bodies, cookies, authorization headers, passwords, tokens, model prompts, and camera content are never logged by this middleware.

Ship stdout/stderr to the centralized log collector without parsing human-readable prefixes. Retain security and error logs according to the incident-response policy, and configure log rotation/quotas so logging cannot exhaust the container filesystem.

Key metrics to monitor:
- `task_completion` — task success rate
- `duplicate_action` — idempotent replay rate
- `privacy_incident` — privacy violations
- Rate limit hits
- Emergency stop activations

## Deployment

### API Server

```bash
NODE_ENV=production PORT=4000 \
  DATABASE_URL=postgres://... REDIS_URL=rediss://... \
  MARK_CORS_ORIGINS=https://app.example.com \
  SESSION_SECRET=... CSRF_SECRET=... \
  npm run start:api
```

Configure the deployment with:

- Startup probe: process launch; do not send traffic until startup migrations and dependency checks complete.
- Liveness probe: `GET /health/live`.
- Readiness probe: `GET /health/ready`; remove the instance from service on HTTP 503.
- Metrics scrape: `GET /metrics` from the monitoring network only.
- Graceful termination: send SIGTERM, allow the configured drain window to complete, then force-stop only after the drain timeout.

### Web Frontend

```bash
cd apps/web
npm run build
# Serve dist/ with nginx or similar, proxying /api to the API server
```

### Docker (recommended)

The repository includes a production `Dockerfile` that:

- Installs from `package-lock.json` with production dependencies only.
- Patches the Debian base packages during image construction.
- Removes the npm CLI from the runtime layer.
- Runs the API as the non-root `node` user.
- Exposes only port 4000 and starts the API directly through the pinned runtime dependency.

Build and validate the release image with:

```bash
npm run security:release
```

The release gate runs `npm audit --omit=dev`, scans repository history with Gitleaks, generates application and image CycloneDX SBOMs, builds the image, and fails on unfixed HIGH or CRITICAL Trivy findings. SBOM files are written to `artifacts/release-security/` locally and uploaded as CI artifacts by `.github/workflows/release-security.yml`; they are not committed to the repository.

### Deployment Rehearsal

Run the isolated production-mode smoke test before deploying the exact release commit:

```bash
npm run test:production-rehearsal
```

The rehearsal builds the production Docker image, starts PostgreSQL 16 and Redis 7.4, waits for `/health/ready`, and verifies `/health/live` plus Prometheus metrics. It then exercises production-mode registration, authenticated session access, CSRF rejection and acceptance, PostgreSQL-backed session persistence across an API restart, SIGTERM connection draining, service recovery, migration version 14, and the persisted user count. The temporary services use host ports `55432`, `56379`, and `54000` and are removed automatically when the test exits. Docker bridge networking is unavailable in the sandbox runner, so the rehearsal intentionally uses host networking; production deployments should use the platform's normal private service network.

### Rollback

Deploy immutable image/version identifiers and keep the previous known-good image available. If a release causes elevated errors, failed readiness, migration errors, or unacceptable latency:

1. Stop new rollout and preserve logs/metrics for the incident window.
2. Route traffic to the last known-good application version if the database schema remains backward compatible.
3. If a migration is not backward compatible, restore the database using the documented backup/restore runbook before reverting application code. Never run an unreviewed destructive down migration in production.
4. Verify `/health/ready`, `/metrics`, authentication, tenant isolation, and one representative read/write workflow.
5. Record the release, migration version, rollback time, observed impact, and follow-up remediation.

## Security Checklist

Before production deployment:

- [ ] `SESSION_SECRET` and `CSRF_SECRET` are set to strong random values
- [ ] `NODE_ENV=production`
- [ ] PostgreSQL is configured with TLS
- [ ] Redis is configured with TLS and authentication
- [ ] Model gateway is in `mock` mode unless real provider is explicitly configured
- [ ] All environment secrets are stored in a secret manager (not in code)
- [ ] Database migrations have been applied
- [ ] Backup strategy is tested
- [ ] Emergency stop procedure is documented and tested
- [ ] Audit log retention policy is defined
- [ ] Rate limits are tuned for expected traffic
- [ ] `npm run security:release` passes for the exact release commit
- [ ] Repository secret scan reports no leaks
- [ ] Application and container SBOMs are archived with the release
- [ ] Container image scan reports zero unfixed HIGH/CRITICAL vulnerabilities
- [ ] Release image runs as a non-root user and contains production dependencies only
