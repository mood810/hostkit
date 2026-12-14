-- Phase 5: per-server settings and reboot/shutdown lifecycle tracking.

ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'production',
  ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS telemetry_interval_seconds INT NOT NULL DEFAULT 15,
  ADD COLUMN IF NOT EXISTS agent_log_level TEXT NOT NULL DEFAULT 'info',
  ADD COLUMN IF NOT EXISTS cpu_alert_percent SMALLINT NOT NULL DEFAULT 90,
  ADD COLUMN IF NOT EXISTS memory_alert_percent SMALLINT NOT NULL DEFAULT 90,
  ADD COLUMN IF NOT EXISTS disk_alert_percent SMALLINT NOT NULL DEFAULT 85,
  ADD COLUMN IF NOT EXISTS settings_updated_at TIMESTAMPTZ;

DO $$ BEGIN
  ALTER TABLE servers ADD CONSTRAINT servers_environment_chk CHECK (environment IN ('production','staging','development'));
  ALTER TABLE servers ADD CONSTRAINT servers_interval_chk CHECK (telemetry_interval_seconds BETWEEN 5 AND 3600);
  ALTER TABLE servers ADD CONSTRAINT servers_log_level_chk CHECK (agent_log_level IN ('debug','info','warn','error'));
  ALTER TABLE servers ADD CONSTRAINT servers_thresholds_chk CHECK (
    cpu_alert_percent BETWEEN 1 AND 100 AND memory_alert_percent BETWEEN 1 AND 100 AND disk_alert_percent BETWEEN 1 AND 100);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

-- One row per reboot/shutdown request. status is the coarse lifecycle;
-- phase is the detailed step shown in the dashboard.
CREATE TABLE IF NOT EXISTS server_reboot_events (
  id UUID PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('reboot','shutdown')),
  reason TEXT NOT NULL DEFAULT '',
  initiated_by TEXT NOT NULL,
  operation_id UUID,
  delay_seconds INT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','rebooting','verifying','completed','failed','cancelled')),
  phase TEXT NOT NULL DEFAULT 'dispatched'
    CHECK (phase IN ('dispatched','scheduled','disconnecting','offline','reconnected','healthy','powered_off','failed','cancelled')),
  message TEXT NOT NULL DEFAULT '',
  boot_time_before TIMESTAMPTZ,
  boot_time_after TIMESTAMPTZ,
  scheduled_for TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  offline_at TIMESTAMPTZ,
  reconnected_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS server_reboot_events_server_idx ON server_reboot_events(server_id, created_at DESC);
CREATE INDEX IF NOT EXISTS server_reboot_events_active_idx ON server_reboot_events(status) WHERE status IN ('pending','rebooting','verifying');
