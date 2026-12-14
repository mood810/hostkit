-- Phase 9 balance: server roles, alert assignment/escalation, extra alert
-- metrics (disk health, network, services, certificates) and the remaining
-- global settings sections.

ALTER TABLE servers ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'general';
DO $$ BEGIN
  ALTER TABLE servers ADD CONSTRAINT servers_role_chk
    CHECK (role IN ('mail','storage','database','application','api','web','worker','general'));
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
CREATE INDEX IF NOT EXISTS servers_role_idx ON servers(role);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS assigned_to TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS assigned_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalation_level INT NOT NULL DEFAULT 0;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ;

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_metric_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_metric_check CHECK (metric IN
  ('cpu','memory','disk','agent_offline','backup_failure','restore_failure','maintenance_failure',
   'disk_health','network','service_failure','certificate_expiry'));

INSERT INTO alert_rules(name, metric, operator, threshold, duration_seconds, severity)
SELECT * FROM (VALUES
  ('Filesystem almost full', 'disk_health', 'gt', 95::float8, 120, 'critical'),
  ('High network throughput (Mbit/s)', 'network', 'gt', 900::float8, 300, 'warning'),
  ('Failed systemd services', 'service_failure', 'gt', 0::float8, 0, 'warning'),
  ('TLS certificate expiring (days)', 'certificate_expiry', 'lt', 14::float8, 0, 'warning')
) AS v(name, metric, operator, threshold, duration_seconds, severity)
WHERE NOT EXISTS (SELECT 1 FROM alert_rules r WHERE r.metric = v.metric);

INSERT INTO global_settings(key, value_json) VALUES
  ('infrastructure', '{"default_environment":"production","default_role":"general","organization":""}'::jsonb),
  ('agent_management', '{"auto_update":false,"update_channel":"stable","telemetry_interval_seconds":15}'::jsonb),
  ('monitoring_defaults', '{"cpu_alert_percent":90,"memory_alert_percent":85,"disk_alert_percent":90,"raw_retention_days":7}'::jsonb),
  ('alert_policies', '{"escalation_enabled":true,"escalate_after_minutes":30,"max_escalation_level":3,"renotify_on_escalation":true}'::jsonb),
  ('backup_defaults', '{"retention_days":30,"verify_after_backup":true,"compression":"zstd"}'::jsonb),
  ('backup_storage', '{"default_destination":"","encrypt_at_rest":true}'::jsonb),
  ('maintenance_defaults', '{"window_minutes":60,"suppress_alerts":true,"require_approval":true}'::jsonb),
  ('ssh', '{"default_port":22,"default_user":"root","session_timeout_minutes":30,"max_sessions":5}'::jsonb),
  ('operation_policies', '{"require_confirmation":true,"default_timeout_seconds":300,"max_concurrent_per_server":3}'::jsonb),
  ('audit', '{"retention_days":365,"export_enabled":true}'::jsonb)
ON CONFLICT (key) DO NOTHING;
