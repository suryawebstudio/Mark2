-- Phase 13: Emergency stop state table (v009)
-- Durable, cross-instance emergency stop / kill switch state.
-- Singleton pattern: a single row with a fixed UUID enforces one
-- emergency-stop state per database.

-- ======================================================================
-- Emergency stop state (singleton row)
-- ======================================================================

-- Fixed UUID for the singleton row. All instances share this row.
CREATE TABLE IF NOT EXISTS emergency_stop_state (
  id UUID PRIMARY KEY DEFAULT '00000000-0000-0000-0000-000000000000'::uuid,
  active BOOLEAN NOT NULL DEFAULT FALSE,
  activated_at TIMESTAMPTZ,
  activated_by TEXT,
  reason TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Check constraint: enforce exactly one row by fixing the id.
ALTER TABLE emergency_stop_state
  ADD CONSTRAINT emergency_stop_state_singleton
  CHECK (id = '00000000-0000-0000-0000-000000000000'::uuid);

-- Seed the initial inactive row (idempotent: same fixed id).
INSERT INTO emergency_stop_state (id, active, activated_at, activated_by, reason, updated_at)
VALUES ('00000000-0000-0000-0000-000000000000', FALSE, NULL, NULL, NULL, NOW())
ON CONFLICT (id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_emergency_stop_state_active ON emergency_stop_state(active);

-- ======================================================================
-- Record migration
-- ======================================================================

INSERT INTO schema_migrations (version, name)
VALUES (9, 'emergency_stop_state')
ON CONFLICT (version) DO NOTHING;
