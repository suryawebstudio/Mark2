-- Phase 13: Emergency stop state table (v009)
-- Durable, cross-instance emergency stop / kill switch state.

-- ======================================================================
-- Emergency stop state (singleton row)
-- ======================================================================
CREATE TABLE IF NOT EXISTS emergency_stop_state (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  active BOOLEAN NOT NULL DEFAULT FALSE,
  activated_at TIMESTAMPTZ,
  activated_by TEXT,
  reason TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed the initial inactive row.
INSERT INTO emergency_stop_state (id, active, activated_at, activated_by, reason, updated_at)
VALUES (gen_random_uuid(), FALSE, NULL, NULL, NULL, NOW())
ON CONFLICT (id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_emergency_stop_state_active ON emergency_stop_state(active);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (9, 'emergency_stop_state')
ON CONFLICT (version) DO NOTHING;
