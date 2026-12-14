-- Baseline schema. Matches the tables previously created inline by the API,
-- so existing databases upgrade without changes.
CREATE TABLE IF NOT EXISTS servers (
 id UUID PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, host TEXT NOT NULL,
 os TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
 agent_token_hash TEXT, last_seen TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS metrics (
 id BIGSERIAL PRIMARY KEY, server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 cpu_percent DOUBLE PRECISION NOT NULL, memory_total_bytes BIGINT NOT NULL,
 memory_used_bytes BIGINT NOT NULL, disk_total_bytes BIGINT NOT NULL,
 disk_used_bytes BIGINT NOT NULL, load1 DOUBLE PRECISION NOT NULL DEFAULT 0,
 collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS metrics_server_time_idx ON metrics(server_id, collected_at DESC);
CREATE TABLE IF NOT EXISTS audit_events (
 id BIGSERIAL PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
 server_id UUID, metadata JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
