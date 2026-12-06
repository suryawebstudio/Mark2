-- Phase 13: Routine schedules (v013)
-- Recurring schedule definitions for persisted routines.

CREATE TABLE IF NOT EXISTS routine_schedules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  routine_id UUID NOT NULL REFERENCES routines(id) ON DELETE CASCADE,
  cron TEXT NOT NULL,
  next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_routine_schedules_routine_id ON routine_schedules(routine_id);
CREATE INDEX IF NOT EXISTS idx_routine_schedules_next_run_at ON routine_schedules(next_run_at);
CREATE INDEX IF NOT EXISTS idx_routine_schedules_enabled ON routine_schedules(enabled);
