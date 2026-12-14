-- Phase 9 completion: more observability integration types and a default maintenance-failure alert rule.
ALTER TABLE observability_integrations DROP CONSTRAINT IF EXISTS observability_integrations_type_check;
ALTER TABLE observability_integrations ADD CONSTRAINT observability_integrations_type_check
  CHECK (type IN ('prometheus','grafana','loki','alertmanager','opentelemetry','alloy','node_exporter','cadvisor'));

INSERT INTO alert_rules(name, metric, operator, threshold, duration_seconds, severity)
SELECT 'Maintenance failed', 'maintenance_failure', 'eq', 1, 0, 'warning'
WHERE NOT EXISTS (SELECT 1 FROM alert_rules WHERE metric='maintenance_failure');
