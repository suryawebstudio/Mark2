-- Phase 10: Model gateway tables (v010)
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Model gateway call audit log
-- ======================================================================
CREATE TABLE IF NOT EXISTS model_gateway_calls (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  model TEXT NOT NULL,
  provider TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  is_mock BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_model_gateway_calls_account_id ON model_gateway_calls(account_id);
CREATE INDEX IF NOT EXISTS idx_model_gateway_calls_provider ON model_gateway_calls(provider);
CREATE INDEX IF NOT EXISTS idx_model_gateway_calls_created_at ON model_gateway_calls(created_at);

-- Record migration
INSERT INTO schema_migrations (version, name)
VALUES (10, 'model_gateway')
ON CONFLICT (version) DO NOTHING;
