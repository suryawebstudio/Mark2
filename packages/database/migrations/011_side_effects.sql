-- Phase 11: Side effect pipeline tables (v011)
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Side effect execution records
-- ======================================================================
CREATE TABLE IF NOT EXISTS side_effects (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  idempotency_key TEXT,
  payload_hash TEXT,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  tool_id TEXT NOT NULL,
  action TEXT NOT NULL,
  input JSONB NOT NULL DEFAULT '{}',
  output JSONB,
  status TEXT NOT NULL DEFAULT 'pending',
  error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_side_effects_user_id ON side_effects(user_id);
CREATE INDEX IF NOT EXISTS idx_side_effects_account_id ON side_effects(account_id);
CREATE INDEX IF NOT EXISTS idx_side_effects_idempotency_key ON side_effects(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_side_effects_payload_hash ON side_effects(payload_hash);
CREATE INDEX IF NOT EXISTS idx_side_effects_status ON side_effects(status);
CREATE INDEX IF NOT EXISTS idx_side_effects_created_at ON side_effects(created_at);

-- Record migration
INSERT INTO schema_migrations (version, name)
VALUES (11, 'side_effects')
ON CONFLICT (version) DO NOTHING;
