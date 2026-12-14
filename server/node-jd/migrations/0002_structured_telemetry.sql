-- Structured telemetry: one table per metric category, a latest-snapshot
-- table for fast reads, and 5-minute rollups for long ranges. Raw tables are
-- pruned by the maintenance job (METRICS_RAW_RETENTION), rollups by
-- METRICS_ROLLUP_RETENTION. The legacy "metrics" table is no longer written.

ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS hostname TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS kernel TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS arch TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS cpu_model TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS logical_cores INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS memory_total_bytes BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS boot_time TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS agent_version TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_collected_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS servers_last_seen_idx ON servers(last_seen);

-- One row per sample. Always written; the other category tables join on
-- (server_id, collected_at) and are skipped when that section failed.
CREATE TABLE IF NOT EXISTS system_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  load1 DOUBLE PRECISION NOT NULL,
  load5 DOUBLE PRECISION NOT NULL,
  load15 DOUBLE PRECISION NOT NULL,
  logical_cores INT NOT NULL,
  uptime_seconds BIGINT NOT NULL,
  boot_time TIMESTAMPTZ,
  net_rx_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  net_tx_bytes_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
  net_rate_valid BOOLEAN NOT NULL DEFAULT false,
  collection_errors JSONB NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (server_id, collected_at)
);
CREATE INDEX IF NOT EXISTS system_metrics_time_idx ON system_metrics(collected_at);

CREATE TABLE IF NOT EXISTS cpu_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  usage_percent DOUBLE PRECISION NOT NULL CHECK (usage_percent BETWEEN 0 AND 100),
  cores INT NOT NULL,
  per_core_percent JSONB NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (server_id, collected_at)
);
CREATE INDEX IF NOT EXISTS cpu_metrics_time_idx ON cpu_metrics(collected_at);

CREATE TABLE IF NOT EXISTS memory_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  total_bytes BIGINT NOT NULL,
  used_bytes BIGINT NOT NULL,
  available_bytes BIGINT NOT NULL,
  free_bytes BIGINT NOT NULL,
  cached_bytes BIGINT NOT NULL,
  buffers_bytes BIGINT NOT NULL,
  used_percent DOUBLE PRECISION NOT NULL CHECK (used_percent BETWEEN 0 AND 100),
  PRIMARY KEY (server_id, collected_at)
);
CREATE INDEX IF NOT EXISTS memory_metrics_time_idx ON memory_metrics(collected_at);

CREATE TABLE IF NOT EXISTS swap_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  total_bytes BIGINT NOT NULL,
  used_bytes BIGINT NOT NULL,
  available_bytes BIGINT NOT NULL,
  used_percent DOUBLE PRECISION NOT NULL CHECK (used_percent BETWEEN 0 AND 100),
  PRIMARY KEY (server_id, collected_at)
);
CREATE INDEX IF NOT EXISTS swap_metrics_time_idx ON swap_metrics(collected_at);

CREATE TABLE IF NOT EXISTS disk_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  mount_point TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  fs_type TEXT NOT NULL DEFAULT '',
  total_bytes BIGINT NOT NULL,
  used_bytes BIGINT NOT NULL,
  available_bytes BIGINT NOT NULL,
  used_percent DOUBLE PRECISION NOT NULL CHECK (used_percent BETWEEN 0 AND 100),
  PRIMARY KEY (server_id, collected_at, mount_point)
);
CREATE INDEX IF NOT EXISTS disk_metrics_time_idx ON disk_metrics(collected_at);

CREATE TABLE IF NOT EXISTS network_metrics (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  interface TEXT NOT NULL,
  addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
  rx_bytes BIGINT NOT NULL,
  tx_bytes BIGINT NOT NULL,
  rx_packets BIGINT NOT NULL,
  tx_packets BIGINT NOT NULL,
  rx_errors BIGINT NOT NULL,
  tx_errors BIGINT NOT NULL,
  rx_bytes_per_sec DOUBLE PRECISION NOT NULL,
  tx_bytes_per_sec DOUBLE PRECISION NOT NULL,
  PRIMARY KEY (server_id, collected_at, interface)
);
CREATE INDEX IF NOT EXISTS network_metrics_time_idx ON network_metrics(collected_at);

-- Latest full snapshot per server (bounded: one row per server).
CREATE TABLE IF NOT EXISTS server_latest_metrics (
  server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  collected_at TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL,
  agent_version TEXT NOT NULL DEFAULT '',
  snapshot JSONB NOT NULL
);

-- 5-minute aggregates used for ranges older than raw retention.
CREATE TABLE IF NOT EXISTS metrics_rollup_5m (
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  bucket TIMESTAMPTZ NOT NULL,
  samples INT NOT NULL,
  cpu_avg DOUBLE PRECISION, cpu_max DOUBLE PRECISION,
  mem_avg DOUBLE PRECISION, mem_max DOUBLE PRECISION,
  swap_avg DOUBLE PRECISION, swap_max DOUBLE PRECISION,
  disk_max DOUBLE PRECISION,
  rx_avg DOUBLE PRECISION, rx_max DOUBLE PRECISION,
  tx_avg DOUBLE PRECISION, tx_max DOUBLE PRECISION,
  load1_avg DOUBLE PRECISION, load1_max DOUBLE PRECISION,
  PRIMARY KEY (server_id, bucket)
);
CREATE INDEX IF NOT EXISTS metrics_rollup_5m_bucket_idx ON metrics_rollup_5m(bucket);
