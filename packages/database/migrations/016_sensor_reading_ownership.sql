-- Phase 16: Sensor-reading ownership (v016)
-- Bind vision sensor readings to the recording user so reads can be
-- authorized by ownership (not just accountId), closing a horizontal
-- authorization gap on GET /v1/vision/sensors/:deviceId.
ALTER TABLE vision_sensor_readings
  ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_vision_sensor_readings_user_id ON vision_sensor_readings(user_id);
