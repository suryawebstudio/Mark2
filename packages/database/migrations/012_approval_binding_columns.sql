-- Phase 12: Approval binding columns (v012)
-- Add action-bound fields to approval_requests for exact, expiring,
-- one-time, atomic confirmation.

-- ======================================================================
-- Approval binding columns
-- ======================================================================

ALTER TABLE approval_requests
  ADD COLUMN IF NOT EXISTS session_id TEXT,
  ADD COLUMN IF NOT EXISTS device_id TEXT,
  ADD COLUMN IF NOT EXISTS task_id TEXT,
  ADD COLUMN IF NOT EXISTS tool_id TEXT,
  ADD COLUMN IF NOT EXISTS tool_version TEXT,
  ADD COLUMN IF NOT EXISTS input_hash TEXT,
  ADD COLUMN IF NOT EXISTS recipient TEXT,
  ADD COLUMN IF NOT EXISTS destination TEXT,
  ADD COLUMN IF NOT EXISTS content TEXT,
  ADD COLUMN IF NOT EXISTS attachments JSONB NOT NULL DEFAULT '[]',
  ADD COLUMN IF NOT EXISTS amount TEXT,
  ADD COLUMN IF NOT EXISTS currency TEXT,
  ADD COLUMN IF NOT EXISTS policy_decision_hash TEXT,
  ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS consumed_by TEXT;

CREATE INDEX IF NOT EXISTS idx_approval_requests_tool_id ON approval_requests(tool_id);
CREATE INDEX IF NOT EXISTS idx_approval_requests_consumed_at ON approval_requests(consumed_at);

-- ======================================================================
-- Record migration
-- ======================================================================

INSERT INTO schema_migrations (version, name)
VALUES (12, 'approval_binding_columns')
ON CONFLICT (version) DO NOTHING;
