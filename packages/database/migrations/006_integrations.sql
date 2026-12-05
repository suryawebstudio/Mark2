-- Phase 8: Integrations connections table (v006)
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Integration connections (per-user/provider connected clients)
-- ======================================================================
CREATE TABLE IF NOT EXISTS integration_connections (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  scopes JSONB NOT NULL DEFAULT '[]',
  connected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  status TEXT NOT NULL DEFAULT 'connected',
  token_scope TEXT
);

CREATE INDEX IF NOT EXISTS idx_integration_connections_user_id ON integration_connections(user_id);
CREATE INDEX IF NOT EXISTS idx_integration_connections_account_id ON integration_connections(account_id);
CREATE INDEX IF NOT EXISTS idx_integration_connections_provider ON integration_connections(provider);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (6, 'integrations')
ON CONFLICT (version) DO NOTHING;
