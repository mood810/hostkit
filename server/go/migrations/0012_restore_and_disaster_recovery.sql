-- Phase 8: restore operations, automated restore testing, snapshot
-- management and disaster recovery planning.
--
-- A restore reads one recovery point (restic snapshot) from its off-server
-- destination and writes it to a target server: the original server or
-- another registered server (cross-server restore). Repository credentials
-- are released to the target server's agent only while its restore runs.

CREATE TABLE IF NOT EXISTS restore_jobs (
  id UUID PRIMARY KEY,
  recovery_point_id UUID NOT NULL REFERENCES backup_recovery_points(id) ON DELETE CASCADE,
  source_server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  target_server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  destination_id UUID NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  -- full | directory | file | postgres | mysql | docker_volume | config
  kind TEXT NOT NULL CHECK (kind IN ('full','directory','file','postgres','mysql','docker_volume','config')),
  -- original: write back to the original paths; alternate: under target_path.
  mode TEXT NOT NULL CHECK (mode IN ('original','alternate')),
  target_path TEXT NOT NULL DEFAULT '',
  -- Paths inside the snapshot to restore (empty = everything).
  paths TEXT[] NOT NULL DEFAULT '{}',
  -- Databases / volumes for database and docker_volume restores.
  targets TEXT[] NOT NULL DEFAULT '{}',
  -- Database restores into an alternate database name (empty = original).
  target_database TEXT NOT NULL DEFAULT '',
  overwrite BOOLEAN NOT NULL DEFAULT false,
  operation_id UUID,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
  progress INT NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT '',
  files_restored BIGINT NOT NULL DEFAULT 0,
  bytes_restored BIGINT NOT NULL DEFAULT 0,
  preflight JSONB NOT NULL DEFAULT '{}'::jsonb,
  requested_by TEXT NOT NULL DEFAULT '',
  confirmed_by TEXT NOT NULL DEFAULT '',
  recovery_run_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS restore_jobs_status_idx ON restore_jobs(status, created_at);
CREATE INDEX IF NOT EXISTS restore_jobs_target_idx ON restore_jobs(target_server_id, created_at DESC);
CREATE INDEX IF NOT EXISTS restore_jobs_source_idx ON restore_jobs(source_server_id, created_at DESC);

-- Automated restore test: restores a recovery point into an isolated sandbox
-- on the server, validates it and removes the sandbox.
CREATE TABLE IF NOT EXISTS restore_tests (
  id UUID PRIMARY KEY,
  recovery_point_id UUID NOT NULL REFERENCES backup_recovery_points(id) ON DELETE CASCADE,
  policy_id UUID REFERENCES backup_policies(id) ON DELETE SET NULL,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  destination_id UUID NOT NULL REFERENCES backup_destinations(id) ON DELETE CASCADE,
  snapshot_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('scheduled','manual','drill')),
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','passed','failed','cancelled')),
  operation_id UUID,
  integrity_ok BOOLEAN NOT NULL DEFAULT false,
  files_verified BIGINT NOT NULL DEFAULT 0,
  bytes_verified BIGINT NOT NULL DEFAULT 0,
  db_consistent BOOLEAN,
  duration_seconds INT NOT NULL DEFAULT 0,
  backup_age_seconds BIGINT NOT NULL DEFAULT 0,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  error TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  recovery_run_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS restore_tests_status_idx ON restore_tests(status, created_at);
CREATE INDEX IF NOT EXISTS restore_tests_server_idx ON restore_tests(server_id, created_at DESC);

-- Scheduled restore testing per backup policy (0 = off).
ALTER TABLE backup_policies ADD COLUMN IF NOT EXISTS restore_test_interval_days INT NOT NULL DEFAULT 0
  CHECK (restore_test_interval_days BETWEEN 0 AND 365);

-- Snapshots are point-in-time copies on the same storage (local filesystem)
-- or the same provider (VM / cloud disk). They are NOT off-server backups.
CREATE TABLE IF NOT EXISTS snapshots (
  id UUID PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('local_fs','vm','cloud_provider')),
  -- local_fs: zfs | lvm | btrfs; vm / cloud_provider: proxmox, aws, hetzner, digitalocean, gcp, azure, vmware, other
  provider TEXT NOT NULL,
  -- zfs dataset, LVM vg/lv, btrfs subvolume path, or provider volume / VM id.
  volume TEXT NOT NULL,
  external_id TEXT NOT NULL DEFAULT '',
  size_bytes BIGINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'creating' CHECK (status IN ('creating','available','restoring','deleting','deleted','failed')),
  operation_id UUID,
  description TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  -- Snapshot expires (is deleted) after this time when set.
  expires_at TIMESTAMPTZ,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS snapshots_server_idx ON snapshots(server_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS snapshots_name_idx ON snapshots(server_id, provider, volume, name) WHERE status <> 'deleted';

-- Disaster recovery plans: recovery objectives and the ordered procedure
-- for a set of servers.
CREATE TABLE IF NOT EXISTS recovery_plans (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL DEFAULT 'tier2' CHECK (tier IN ('tier1','tier2','tier3')),
  server_ids UUID[] NOT NULL DEFAULT '{}',
  group_ids UUID[] NOT NULL DEFAULT '{}',
  rpo_minutes INT NOT NULL DEFAULT 1440 CHECK (rpo_minutes BETWEEN 1 AND 525600),
  rto_minutes INT NOT NULL DEFAULT 240 CHECK (rto_minutes BETWEEN 1 AND 525600),
  -- Lower first. Plans are recovered in priority order.
  priority INT NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 100),
  -- Plans that must be recovered before this one (e.g. DNS before mail).
  depends_on UUID[] NOT NULL DEFAULT '{}',
  -- Ordered steps: [{title, detail, server_id?, kind}]
  steps JSONB NOT NULL DEFAULT '[]'::jsonb,
  -- [{name, role, phone, email}]
  contacts JSONB NOT NULL DEFAULT '[]'::jsonb,
  notes TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS recovery_plans_name_idx ON recovery_plans (LOWER(name));

-- A recovery run is a DR drill or a real recovery of one plan.
CREATE TABLE IF NOT EXISTS recovery_runs (
  id UUID PRIMARY KEY,
  plan_id UUID NOT NULL REFERENCES recovery_plans(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('drill','incident')),
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','passed','failed','aborted')),
  -- Copy of the plan steps with per-step state: [{title, detail, done, done_at, done_by, note}]
  steps JSONB NOT NULL DEFAULT '[]'::jsonb,
  rto_minutes INT NOT NULL,
  rpo_minutes INT NOT NULL,
  -- Age of the newest usable recovery point (worst server) when the run started.
  data_loss_seconds BIGINT,
  notes TEXT NOT NULL DEFAULT '',
  started_by TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  duration_seconds INT
);
CREATE INDEX IF NOT EXISTS recovery_runs_plan_idx ON recovery_runs(plan_id, started_at DESC);
