-- Phase 14: Connected-device independent lock causes (v014)
-- Keeps emergency-stop, maintenance, fault, policy, and physical-interlock causes separate.

ALTER TABLE connected_devices
  ADD COLUMN IF NOT EXISTS lock_causes JSONB NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_connected_devices_lock_causes
  ON connected_devices USING GIN (lock_causes);
