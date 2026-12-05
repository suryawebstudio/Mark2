-- Phase 9: Cache, observability, policy, storage, tools tables (v007)
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Cache entries (dual-mode: Redis + PostgreSQL + in-memory)
-- ======================================================================
CREATE TABLE IF NOT EXISTS cache_entries (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cache_entries_account_id ON cache_entries(account_id);
CREATE INDEX IF NOT EXISTS idx_cache_entries_expires_at ON cache_entries(expires_at);

-- ======================================================================
-- Observability metrics
-- ======================================================================
CREATE TABLE IF NOT EXISTS observability_metrics (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  value NUMERIC NOT NULL,
  labels JSONB NOT NULL DEFAULT '{}',
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_observability_metrics_name ON observability_metrics(name);
CREATE INDEX IF NOT EXISTS idx_observability_metrics_account_id ON observability_metrics(account_id);
CREATE INDEX IF NOT EXISTS idx_observability_metrics_timestamp ON observability_metrics(timestamp);

-- ======================================================================
-- Observability logs
-- ======================================================================
CREATE TABLE IF NOT EXISTS observability_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  level TEXT NOT NULL,
  message TEXT NOT NULL,
  service TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  labels JSONB NOT NULL DEFAULT '{}',
  redacted BOOLEAN NOT NULL DEFAULT true,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_observability_logs_level ON observability_logs(level);
CREATE INDEX IF NOT EXISTS idx_observability_logs_service ON observability_logs(service);
CREATE INDEX IF NOT EXISTS idx_observability_logs_account_id ON observability_logs(account_id);
CREATE INDEX IF NOT EXISTS idx_observability_logs_timestamp ON observability_logs(timestamp);

-- ======================================================================
-- Observability health checks
-- ======================================================================
CREATE TABLE IF NOT EXISTS observability_health (
  service TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'healthy',
  latency_ms INTEGER NOT NULL DEFAULT 0,
  checks JSONB NOT NULL DEFAULT '[]',
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_observability_health_account_id ON observability_health(account_id);

-- ======================================================================
-- Observability alerts
-- ======================================================================
CREATE TABLE IF NOT EXISTS observability_alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  rule TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  message TEXT NOT NULL,
  triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resolved_at TIMESTAMPTZ,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_observability_alerts_rule ON observability_alerts(rule);
CREATE INDEX IF NOT EXISTS idx_observability_alerts_severity ON observability_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_observability_alerts_account_id ON observability_alerts(account_id);
CREATE INDEX IF NOT EXISTS idx_observability_alerts_triggered_at ON observability_alerts(triggered_at);

-- ======================================================================
-- Policy decisions
-- ======================================================================
CREATE TABLE IF NOT EXISTS policy_decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  tool_id TEXT NOT NULL,
  risk TEXT NOT NULL,
  platform TEXT NOT NULL,
  decision TEXT NOT NULL,
  reasons JSONB NOT NULL DEFAULT '[]',
  required_confirmation BOOLEAN NOT NULL DEFAULT false,
  idempotency_key TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_policy_decisions_actor ON policy_decisions(actor);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_account_id ON policy_decisions(account_id);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_tool_id ON policy_decisions(tool_id);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_decision ON policy_decisions(decision);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_created_at ON policy_decisions(created_at);

-- ======================================================================
-- Storage objects (dual-mode: S3 + PostgreSQL + in-memory)
-- ======================================================================
CREATE TABLE IF NOT EXISTS storage_objects (
  key TEXT PRIMARY KEY,
  bucket TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  content_type TEXT,
  content_length INTEGER NOT NULL DEFAULT 0,
  etag TEXT,
  data BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_storage_objects_bucket ON storage_objects(bucket);
CREATE INDEX IF NOT EXISTS idx_storage_objects_account_id ON storage_objects(account_id);

-- ======================================================================
-- Tool executions
-- ======================================================================
CREATE TABLE IF NOT EXISTS tool_executions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tool_id TEXT NOT NULL,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  input JSONB NOT NULL DEFAULT '{}',
  output JSONB,
  status TEXT NOT NULL DEFAULT 'ok',
  error TEXT,
  idempotency_key TEXT,
  payload_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tool_executions_tool_id ON tool_executions(tool_id);
CREATE INDEX IF NOT EXISTS idx_tool_executions_user_id ON tool_executions(user_id);
CREATE INDEX IF NOT EXISTS idx_tool_executions_account_id ON tool_executions(account_id);
CREATE INDEX IF NOT EXISTS idx_tool_executions_status ON tool_executions(status);
CREATE INDEX IF NOT EXISTS idx_tool_executions_created_at ON tool_executions(created_at);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (7, 'cache_observability_policy_storage_tools')
ON CONFLICT (version) DO NOTHING;
