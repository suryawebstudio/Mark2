-- Phase 12: Idempotency columns for tool_executions (v008)
-- Adds idempotency lock table for distributed concurrency control.
-- (idempotency_key and payload_hash columns were added to tool_executions in v007)

-- ======================================================================
-- Side-effect execution locks (distributed concurrency control)
-- ======================================================================
CREATE TABLE IF NOT EXISTS side_effect_locks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  lock_key TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_side_effect_locks_lock_key ON side_effect_locks(lock_key);
CREATE INDEX IF NOT EXISTS idx_side_effect_locks_expires_at ON side_effect_locks(expires_at);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (8, 'idempotency_columns')
ON CONFLICT (version) DO NOTHING;
