-- Phase 9: global settings, server environments, alert rules and alerts,
-- notification channels and external observability integrations.
--
-- server_groups already exists (Phase 6, maintenance targeting); it gains a
-- display colour, and servers gain a primary group and an environment.

CREATE TABLE IF NOT EXISTS global_settings (
  key TEXT PRIMARY KEY,
  value_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO global_settings(key, value_json) VALUES
  ('general', '{"heartbeat_timeout_sec":60,"telemetry_retention_days":30}'::jsonb),
  ('security', '{"session_timeout_minutes":1440}'::jsonb)
ON CONFLICT (key) DO NOTHING;

ALTER TABLE server_groups ADD COLUMN IF NOT EXISTS color TEXT NOT NULL DEFAULT '#3b82f6';

ALTER TABLE servers ADD COLUMN IF NOT EXISTS group_id UUID REFERENCES server_groups(id) ON DELETE SET NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'production';
DO $$ BEGIN
  ALTER TABLE servers ADD CONSTRAINT servers_environment_chk
    CHECK (environment IN ('production','staging','development','testing'));
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
CREATE INDEX IF NOT EXISTS servers_group_idx ON servers(group_id);

CREATE TABLE IF NOT EXISTS alert_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  metric TEXT NOT NULL CHECK (metric IN ('cpu','memory','disk','agent_offline','backup_failure','restore_failure','maintenance_failure')),
  operator TEXT NOT NULL DEFAULT 'gt' CHECK (operator IN ('gt','lt','eq')),
  threshold DOUBLE PRECISION NOT NULL,
  duration_seconds INT NOT NULL DEFAULT 60,
  severity TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('critical','warning','info')),
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO alert_rules(name, metric, operator, threshold, duration_seconds, severity)
SELECT * FROM (VALUES
  ('High CPU usage', 'cpu', 'gt', 90::float8, 60, 'critical'),
  ('High memory usage', 'memory', 'gt', 85::float8, 60, 'warning'),
  ('Disk almost full', 'disk', 'gt', 90::float8, 60, 'critical'),
  ('Agent offline', 'agent_offline', 'gt', 180::float8, 0, 'critical'),
  ('Backup failed', 'backup_failure', 'eq', 1::float8, 0, 'critical'),
  ('Restore test failed', 'restore_failure', 'eq', 1::float8, 0, 'warning')
) AS v(name, metric, operator, threshold, duration_seconds, severity)
WHERE NOT EXISTS (SELECT 1 FROM alert_rules);

CREATE TABLE IF NOT EXISTS alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id UUID REFERENCES servers(id) ON DELETE CASCADE,
  rule_id UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
  metric TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical','warning','info')),
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  value DOUBLE PRECISION,
  threshold DOUBLE PRECISION,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','acknowledged','resolved')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  acknowledged_at TIMESTAMPTZ,
  acknowledged_by TEXT,
  resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS alerts_status_severity_idx ON alerts(status, severity);
CREATE INDEX IF NOT EXISTS alerts_server_created_idx ON alerts(server_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('slack','discord','telegram','email','webhook')),
  config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS observability_integrations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('prometheus','grafana','loki','alertmanager','opentelemetry')),
  url TEXT NOT NULL,
  api_token TEXT DEFAULT '',
  config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  enabled BOOLEAN NOT NULL DEFAULT true,
  health_status TEXT NOT NULL DEFAULT 'unknown' CHECK (health_status IN ('healthy','degraded','down','unknown')),
  last_checked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
