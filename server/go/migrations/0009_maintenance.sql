-- Phase 6: scheduled maintenance (windows, runs, per-server steps,
-- notifications) and server groups used to target maintenance.

CREATE TABLE IF NOT EXISTS server_groups (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS server_groups_name_idx ON server_groups (LOWER(name));

CREATE TABLE IF NOT EXISTS server_group_members (
  group_id UUID NOT NULL REFERENCES server_groups(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, server_id)
);
CREATE INDEX IF NOT EXISTS server_group_members_server_idx ON server_group_members(server_id);

-- A maintenance window is a (possibly recurring) plan. Times are stored as
-- UTC instants for the first occurrence plus the IANA timezone used to
-- expand recurrences on local wall-clock time.
CREATE TABLE IF NOT EXISTS maintenance_windows (
  id UUID PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  procedure TEXT NOT NULL DEFAULT '',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  starts_at TIMESTAMPTZ NOT NULL,
  ends_at TIMESTAMPTZ NOT NULL,
  recurrence TEXT NOT NULL DEFAULT 'none' CHECK (recurrence IN ('none','daily','weekly','monthly')),
  recurrence_until TIMESTAMPTZ,
  server_ids UUID[] NOT NULL DEFAULT '{}',
  group_ids UUID[] NOT NULL DEFAULT '{}',
  responsible TEXT[] NOT NULL DEFAULT '{}',
  steps JSONB NOT NULL DEFAULT '[]'::jsonb,
  suppress_alerts BOOLEAN NOT NULL DEFAULT true,
  notify_before_minutes INT NOT NULL DEFAULT 60 CHECK (notify_before_minutes BETWEEN 0 AND 10080),
  status TEXT NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled','cancelled')),
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS maintenance_windows_status_idx ON maintenance_windows(status, starts_at);

-- One run per window occurrence.
CREATE TABLE IF NOT EXISTS maintenance_runs (
  id UUID PRIMARY KEY,
  window_id UUID NOT NULL REFERENCES maintenance_windows(id) ON DELETE CASCADE,
  occurrence_start TIMESTAMPTZ NOT NULL,
  occurrence_end TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','completed','failed','cancelled')),
  server_ids UUID[] NOT NULL DEFAULT '{}',
  suppress_alerts BOOLEAN NOT NULL DEFAULT true,
  message TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  UNIQUE (window_id, occurrence_start)
);
CREATE INDEX IF NOT EXISTS maintenance_runs_status_idx ON maintenance_runs(status, occurrence_start DESC);

CREATE TABLE IF NOT EXISTS maintenance_run_steps (
  id UUID PRIMARY KEY,
  run_id UUID NOT NULL REFERENCES maintenance_runs(id) ON DELETE CASCADE,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  step_index INT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  operation_type TEXT NOT NULL DEFAULT '',
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  operation_id UUID,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','verifying','succeeded','failed','skipped')),
  message TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  UNIQUE (run_id, server_id, step_index)
);
CREATE INDEX IF NOT EXISTS maintenance_run_steps_run_idx ON maintenance_run_steps(run_id);

CREATE TABLE IF NOT EXISTS maintenance_notifications (
  id UUID PRIMARY KEY,
  window_id UUID NOT NULL REFERENCES maintenance_windows(id) ON DELETE CASCADE,
  run_id UUID REFERENCES maintenance_runs(id) ON DELETE CASCADE,
  occurrence_start TIMESTAMPTZ,
  kind TEXT NOT NULL CHECK (kind IN ('scheduled','updated','reminder','started','completed','failed','cancelled')),
  title TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  recipients TEXT[] NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  read_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS maintenance_notifications_created_idx ON maintenance_notifications(created_at DESC);
-- At most one reminder/started/completed/failed notice per occurrence.
CREATE UNIQUE INDEX IF NOT EXISTS maintenance_notifications_once_idx
  ON maintenance_notifications(window_id, occurrence_start, kind)
  WHERE occurrence_start IS NOT NULL AND kind IN ('reminder','started','completed','failed');
