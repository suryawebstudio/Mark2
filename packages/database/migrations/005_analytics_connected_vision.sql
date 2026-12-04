-- Phase 7: Analytics, Connected, Vision tables (v005)
-- Tenant isolation via account_id with ON DELETE CASCADE from accounts.

-- ======================================================================
-- Analytics metrics
-- ======================================================================
CREATE TABLE IF NOT EXISTS analytics_metrics (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  formula TEXT NOT NULL,
  unit TEXT NOT NULL,
  currency TEXT,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  fiscal_period TEXT NOT NULL DEFAULT 'calendar_month',
  source TEXT NOT NULL,
  owner TEXT
);

CREATE INDEX IF NOT EXISTS idx_analytics_metrics_user_id ON analytics_metrics(user_id);
CREATE INDEX IF NOT EXISTS idx_analytics_metrics_account_id ON analytics_metrics(account_id);

-- ======================================================================
-- Analytics metric values
-- ======================================================================
CREATE TABLE IF NOT EXISTS analytics_metric_values (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  metric_id UUID NOT NULL REFERENCES analytics_metrics(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  value NUMERIC NOT NULL,
  as_of TIMESTAMPTZ NOT NULL,
  date_range_start TIMESTAMPTZ NOT NULL,
  date_range_end TIMESTAMPTZ NOT NULL,
  source TEXT NOT NULL,
  assumptions JSONB NOT NULL DEFAULT '[]',
  is_forecast BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_analytics_metric_values_metric_id ON analytics_metric_values(metric_id);
CREATE INDEX IF NOT EXISTS idx_analytics_metric_values_account_id ON analytics_metric_values(account_id);
CREATE INDEX IF NOT EXISTS idx_analytics_metric_values_as_of ON analytics_metric_values(as_of);

-- ======================================================================
-- Analytics reports
-- ======================================================================
CREATE TABLE IF NOT EXISTS analytics_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  sections JSONB NOT NULL DEFAULT '[]',
  generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  sources JSONB NOT NULL DEFAULT '[]',
  assumptions JSONB NOT NULL DEFAULT '[]',
  human_review_required BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_analytics_reports_user_id ON analytics_reports(user_id);
CREATE INDEX IF NOT EXISTS idx_analytics_reports_account_id ON analytics_reports(account_id);

-- ======================================================================
-- Analytics dashboards
-- ======================================================================
CREATE TABLE IF NOT EXISTS analytics_dashboards (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  widgets JSONB NOT NULL DEFAULT '[]',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analytics_dashboards_user_id ON analytics_dashboards(user_id);
CREATE INDEX IF NOT EXISTS idx_analytics_dashboards_account_id ON analytics_dashboards(account_id);

-- ======================================================================
-- Connected devices
-- ======================================================================
CREATE TABLE IF NOT EXISTS connected_devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  platform TEXT NOT NULL,
  state JSONB NOT NULL DEFAULT '{}',
  online BOOLEAN NOT NULL DEFAULT true,
  hardware_locked BOOLEAN NOT NULL DEFAULT false,
  emergency_stop BOOLEAN NOT NULL DEFAULT false,
  visible_state BOOLEAN NOT NULL DEFAULT true,
  last_updated TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connected_devices_user_id ON connected_devices(user_id);
CREATE INDEX IF NOT EXISTS idx_connected_devices_account_id ON connected_devices(account_id);

-- ======================================================================
-- Connected commands
-- ======================================================================
CREATE TABLE IF NOT EXISTS connected_commands (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES connected_devices(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  command TEXT NOT NULL,
  parameters JSONB NOT NULL DEFAULT '{}',
  risk TEXT NOT NULL,
  requires_confirmation BOOLEAN NOT NULL,
  executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  result JSONB,
  hardware_enforced BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_connected_commands_device_id ON connected_commands(device_id);
CREATE INDEX IF NOT EXISTS idx_connected_commands_user_id ON connected_commands(user_id);
CREATE INDEX IF NOT EXISTS idx_connected_commands_account_id ON connected_commands(account_id);

-- ======================================================================
-- Vision snapshots
-- ======================================================================
CREATE TABLE IF NOT EXISTS vision_snapshots (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  device_id UUID NOT NULL REFERENCES connected_devices(id) ON DELETE CASCADE,
  captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  analysis TEXT,
  ocr_text TEXT,
  consumed_locally BOOLEAN NOT NULL DEFAULT true
);

CREATE INDEX IF NOT EXISTS idx_vision_snapshots_user_id ON vision_snapshots(user_id);
CREATE INDEX IF NOT EXISTS idx_vision_snapshots_account_id ON vision_snapshots(account_id);
CREATE INDEX IF NOT EXISTS idx_vision_snapshots_device_id ON vision_snapshots(device_id);

-- ======================================================================
-- Vision security check modes
-- ======================================================================
CREATE TABLE IF NOT EXISTS vision_security_modes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  device_id UUID NOT NULL REFERENCES connected_devices(id) ON DELETE CASCADE,
  active BOOLEAN NOT NULL DEFAULT true,
  duration_minutes INTEGER NOT NULL DEFAULT 30,
  started_at TIMESTAMPTZ,
  stopped_at TIMESTAMPTZ,
  visible_indicator BOOLEAN NOT NULL DEFAULT true,
  local_first BOOLEAN NOT NULL DEFAULT true,
  retention_policy TEXT NOT NULL DEFAULT '24h',
  alerts JSONB NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_vision_security_modes_user_id ON vision_security_modes(user_id);
CREATE INDEX IF NOT EXISTS idx_vision_security_modes_account_id ON vision_security_modes(account_id);

-- ======================================================================
-- Vision sensor readings
-- ======================================================================
CREATE TABLE IF NOT EXISTS vision_sensor_readings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL REFERENCES connected_devices(id) ON DELETE CASCADE,
  account_id UUID REFERENCES accounts(id) ON DELETE CASCADE,
  sensor_type TEXT NOT NULL,
  value JSONB NOT NULL,
  unit TEXT,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  threshold_breach BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX IF NOT EXISTS idx_vision_sensor_readings_device_id ON vision_sensor_readings(device_id);
CREATE INDEX IF NOT EXISTS idx_vision_sensor_readings_account_id ON vision_sensor_readings(account_id);

-- ======================================================================
-- Record migration
-- ======================================================================
INSERT INTO schema_migrations (version, name)
VALUES (5, 'analytics_connected_vision')
ON CONFLICT (version) DO NOTHING;
