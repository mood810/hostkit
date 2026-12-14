-- Phase 7: backup engine, scheduling, retention, off-server destinations and
-- encryption. Backups are restic repositories (client-side AES-256 +
-- Poly1305 authenticated encryption, content-defined dedup / incremental).
-- Destination credentials and repository passwords are stored only sealed
-- (AES-256-GCM) with BACKUP_CREDENTIAL_KEY, which never lives in the database
-- or on the backup storage.

CREATE TABLE IF NOT EXISTS backup_destinations (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('s3','r2','b2','gcs','sftp','rest')),
  -- Non-secret location: endpoint, bucket, prefix, region, host, port, path, user.
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- Sealed JSON with access keys / passwords / private keys.
  credentials_sealed BYTEA,
  -- Sealed restic repository password (one repository per destination,
  -- servers separated by host tag and per-server sub-path).
  repo_password_sealed BYTEA NOT NULL,
  key_version INT NOT NULL DEFAULT 1,
  is_default BOOLEAN NOT NULL DEFAULT false,
  object_lock BOOLEAN NOT NULL DEFAULT false,
  status TEXT NOT NULL DEFAULT 'untested' CHECK (status IN ('untested','ok','error')),
  last_tested_at TIMESTAMPTZ,
  last_error TEXT NOT NULL DEFAULT '',
  used_bytes BIGINT NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS backup_destinations_name_idx ON backup_destinations (LOWER(name));
CREATE UNIQUE INDEX IF NOT EXISTS backup_destinations_default_idx ON backup_destinations (is_default) WHERE is_default;

CREATE TABLE IF NOT EXISTS backup_policies (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL CHECK (kind IN ('filesystem','full','config','postgres','mysql','docker_volumes')),
  server_ids UUID[] NOT NULL DEFAULT '{}',
  group_ids UUID[] NOT NULL DEFAULT '{}',
  -- Primary destination plus optional extra copies.
  destination_ids UUID[] NOT NULL DEFAULT '{}',
  include_paths TEXT[] NOT NULL DEFAULT '{}',
  exclude_paths TEXT[] NOT NULL DEFAULT '{}',
  -- postgres/mysql: database names; docker_volumes: volume names.
  targets TEXT[] NOT NULL DEFAULT '{}',
  schedule TEXT NOT NULL DEFAULT 'daily', -- hourly|daily|weekly|monthly|manual|cron:<5 fields>
  schedule_time TEXT NOT NULL DEFAULT '02:00',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  window_minutes INT NOT NULL DEFAULT 0 CHECK (window_minutes BETWEEN 0 AND 1440),
  max_concurrent INT NOT NULL DEFAULT 2 CHECK (max_concurrent BETWEEN 1 AND 50),
  max_retries INT NOT NULL DEFAULT 2 CHECK (max_retries BETWEEN 0 AND 10),
  retry_delay_minutes INT NOT NULL DEFAULT 15 CHECK (retry_delay_minutes BETWEEN 1 AND 1440),
  bandwidth_kbps INT NOT NULL DEFAULT 0 CHECK (bandwidth_kbps >= 0),
  priority INT NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
  keep_last INT NOT NULL DEFAULT 3 CHECK (keep_last >= 0),
  keep_hourly INT NOT NULL DEFAULT 0 CHECK (keep_hourly >= 0),
  keep_daily INT NOT NULL DEFAULT 7 CHECK (keep_daily >= 0),
  keep_weekly INT NOT NULL DEFAULT 4 CHECK (keep_weekly >= 0),
  keep_monthly INT NOT NULL DEFAULT 6 CHECK (keep_monthly >= 0),
  keep_yearly INT NOT NULL DEFAULT 1 CHECK (keep_yearly >= 0),
  verify_after BOOLEAN NOT NULL DEFAULT true,
  notify_on_failure BOOLEAN NOT NULL DEFAULT true,
  enabled BOOLEAN NOT NULL DEFAULT true,
  last_scheduled_at TIMESTAMPTZ,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One job = one backup of one server to one destination.
CREATE TABLE IF NOT EXISTS backup_jobs (
  id UUID PRIMARY KEY,
  policy_id UUID REFERENCES backup_policies(id) ON DELETE SET NULL,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  destination_id UUID NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('scheduled','manual','retry','maintenance')),
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','verifying','succeeded','failed','cancelled')),
  priority INT NOT NULL DEFAULT 5,
  attempt INT NOT NULL DEFAULT 1,
  retry_after TIMESTAMPTZ,
  operation_id UUID,
  verify_operation_id UUID,
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  progress INT NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  snapshot_id TEXT NOT NULL DEFAULT '',
  files_new BIGINT NOT NULL DEFAULT 0,
  files_total BIGINT NOT NULL DEFAULT 0,
  bytes_added BIGINT NOT NULL DEFAULT 0,
  bytes_processed BIGINT NOT NULL DEFAULT 0,
  requested_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS backup_jobs_status_idx ON backup_jobs(status, priority DESC, created_at);
CREATE INDEX IF NOT EXISTS backup_jobs_server_idx ON backup_jobs(server_id, created_at DESC);

-- A recovery point is one restic snapshot that exists off-server.
CREATE TABLE IF NOT EXISTS backup_recovery_points (
  id UUID PRIMARY KEY,
  job_id UUID REFERENCES backup_jobs(id) ON DELETE SET NULL,
  policy_id UUID REFERENCES backup_policies(id) ON DELETE SET NULL,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  destination_id UUID NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  paths TEXT[] NOT NULL DEFAULT '{}',
  size_bytes BIGINT NOT NULL DEFAULT 0,
  added_bytes BIGINT NOT NULL DEFAULT 0,
  file_count BIGINT NOT NULL DEFAULT 0,
  -- verification: 'unverified' (upload finished only), 'integrity_ok'
  -- (restic check with data read passed), 'failed'. 'restore_tested' is set
  -- by Phase 8 restore testing; uploads alone never count as verified.
  verification TEXT NOT NULL DEFAULT 'unverified' CHECK (verification IN ('unverified','integrity_ok','restore_tested','failed')),
  verified_at TIMESTAMPTZ,
  locked BOOLEAN NOT NULL DEFAULT false,
  lock_reason TEXT NOT NULL DEFAULT '',
  locked_by TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'available' CHECK (status IN ('available','pruning','pruned')),
  prune_operation_id UUID,
  pruned_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (destination_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS backup_rp_server_idx ON backup_recovery_points(server_id, created_at DESC);

CREATE TABLE IF NOT EXISTS backup_notifications (
  id UUID PRIMARY KEY,
  job_id UUID REFERENCES backup_jobs(id) ON DELETE CASCADE,
  server_id UUID REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('failed','succeeded','verify_failed','destination_error','retention')),
  title TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  read_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS backup_notifications_created_idx ON backup_notifications(created_at DESC);
