-- Phase 14: Add lock_causes column to connected_devices (v013)
-- Independent lock causes per device. A device is hardwareLocked if ANY cause is active.

ALTER TABLE connected_devices
  ADD COLUMN IF NOT EXISTS lock_causes JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_connected_devices_lock_causes ON connected_devices USING GIN(lock_causes);
