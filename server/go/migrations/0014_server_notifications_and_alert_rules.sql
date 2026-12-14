-- Per-server notification channels and alert threshold overrides.
CREATE TABLE IF NOT EXISTS server_notifications (
    server_id      UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    inherit_global BOOLEAN NOT NULL DEFAULT true,
    channels_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    events_json    JSONB NOT NULL DEFAULT '{"critical":true,"warning":true,"backups":true,"lifecycle":true,"reports":false}'::jsonb,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS server_alert_rules (
    server_id             UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    inherit_global        BOOLEAN NOT NULL DEFAULT true,
    cpu_warning_pct       DOUBLE PRECISION NOT NULL DEFAULT 80,
    cpu_critical_pct      DOUBLE PRECISION NOT NULL DEFAULT 95,
    cpu_duration_sec      INT NOT NULL DEFAULT 180,
    memory_warning_pct    DOUBLE PRECISION NOT NULL DEFAULT 85,
    memory_critical_pct   DOUBLE PRECISION NOT NULL DEFAULT 95,
    disk_warning_pct      DOUBLE PRECISION NOT NULL DEFAULT 85,
    disk_critical_pct     DOUBLE PRECISION NOT NULL DEFAULT 92,
    disk_min_free_gb      DOUBLE PRECISION NOT NULL DEFAULT 5,
    heartbeat_timeout_sec INT NOT NULL DEFAULT 120,
    watchdog_services     TEXT[] NOT NULL DEFAULT '{}',
    silenced_until        TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
