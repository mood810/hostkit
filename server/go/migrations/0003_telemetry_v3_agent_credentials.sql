-- Telemetry v3 (agent >= 0.4) and agent credential lifecycle.
-- All changes are additive; older agents keep working and their new
-- columns stay NULL / default.

-- CPU time breakdown. NULL for samples from agents that do not send it.
ALTER TABLE cpu_metrics
  ADD COLUMN IF NOT EXISTS user_percent DOUBLE PRECISION CHECK (user_percent BETWEEN 0 AND 100),
  ADD COLUMN IF NOT EXISTS system_percent DOUBLE PRECISION CHECK (system_percent BETWEEN 0 AND 100),
  ADD COLUMN IF NOT EXISTS iowait_percent DOUBLE PRECISION CHECK (iowait_percent BETWEEN 0 AND 100),
  ADD COLUMN IF NOT EXISTS steal_percent DOUBLE PRECISION CHECK (steal_percent BETWEEN 0 AND 100);

-- Interface classification and packet rates. Totals in system_metrics only
-- sum physical interfaces, so container bridges/veth pairs are not counted twice.
ALTER TABLE network_metrics
  ADD COLUMN IF NOT EXISTS is_virtual BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS link_up BOOLEAN,
  ADD COLUMN IF NOT EXISTS rx_packets_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS tx_packets_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0;

ALTER TABLE system_metrics
  ADD COLUMN IF NOT EXISTS net_totals_scope TEXT NOT NULL DEFAULT '';

-- iowait history survives raw retention through the rollups.
ALTER TABLE metrics_rollup_5m
  ADD COLUMN IF NOT EXISTS iowait_avg DOUBLE PRECISION,
  ADD COLUMN IF NOT EXISTS iowait_max DOUBLE PRECISION;

-- Agent credential lifecycle. agent_token_hash stays the only stored form of
-- the credential; revocation clears it.
ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS agent_token_created_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS agent_token_revoked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS audit_events_server_time_idx ON audit_events(server_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_time_idx ON audit_events(created_at);
