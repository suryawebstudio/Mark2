-- Phase 5: Routines and Approvals tables (v003)
-- Routine definitions, executions, approval requests, and decisions.
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Routines (pre-authorized recurring task templates)
-- ======================================================================
CREATE TABLE IF NOT EXISTS routines (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  steps JSONB NOT NULL DEFAULT '[]',
  data_sources JSONB NOT NULL DEFAULT '[]',
  devices JSONB NOT NULL DEFAULT '[]',
  accounts JSONB NOT NULL DEFAULT '[]',
  recipients JSONB NOT NULL DEFAULT '[]',
  time_window TEXT,
  spending_limit TEXT,
  allowed_side_effects JSONB NOT NULL DEFAULT '[]',
  confirmation_policy TEXT NOT NULL DEFAULT 'consequential',
  expires_at TIMESTAMPTZ,
  review_date TIMESTAMPTZ,
  kill_switch BOOLEAN NOT NULL DEFAULT true,
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_routines_user_id ON routines(user_id);
CREATE INDEX IF NOT EXISTS idx_routines_account_id ON routines(account_id);
CREATE INDEX IF NOT EXISTS idx_routines_enabled ON routines(enabled);

-- ======================================================================
-- Routine executions (audit log of routine runs)
-- ======================================================================
CREATE TABLE IF NOT EXISTS routine_executions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  routine_id UUID NOT NULL REFERENCES routines(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'planned',
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  results JSONB NOT NULL DEFAULT '[]',
  kill_switch_used BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_routine_executions_routine_id ON routine_executions(routine_id);
CREATE INDEX IF NOT EXISTS idx_routine_executions_user_id ON routine_executions(user_id);
CREATE INDEX IF NOT EXISTS idx_routine_executions_account_id ON routine_executions(account_id);
CREATE INDEX IF NOT EXISTS idx_routine_executions_status ON routine_executions(status);

-- ======================================================================
-- Approval requests (consequential action approvals)
-- ======================================================================
CREATE TABLE IF NOT EXISTS approval_requests (
  action_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor TEXT NOT NULL,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  action TEXT NOT NULL,
  consequence TEXT NOT NULL,
  risk TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  context JSONB NOT NULL DEFAULT '{}',
  state TEXT NOT NULL DEFAULT 'pending'
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_account_id ON approval_requests(account_id);
CREATE INDEX IF NOT EXISTS idx_approval_requests_idempotency_key ON approval_requests(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_approval_requests_state ON approval_requests(state);
CREATE INDEX IF NOT EXISTS idx_approval_requests_expires_at ON approval_requests(expires_at);

-- ======================================================================
-- Approval decisions
-- ======================================================================
CREATE TABLE IF NOT EXISTS approval_decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  action_id UUID NOT NULL REFERENCES approval_requests(action_id) ON DELETE CASCADE,
  decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected', 'escalated')),
  decided_by TEXT NOT NULL,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_approval_decisions_action_id ON approval_decisions(action_id);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (3, 'routines_and_approvals')
ON CONFLICT (version) DO NOTHING;
