-- Phase 1: operations/job infrastructure, agent capability discovery and
-- append-only audit records. All changes are additive; agents that predate
-- the operations protocol keep reporting telemetry unchanged.

-- Agent capabilities reported on every operations poll.
ALTER TABLE servers
  ADD COLUMN IF NOT EXISTS agent_protocol INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS agent_capabilities JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS agent_capabilities_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS agent_last_poll_at TIMESTAMPTZ;

-- One row per requested operation. Durable state lives here; agents only
-- ever see operations for their own server.
CREATE TABLE IF NOT EXISTS operation_jobs (
  id UUID PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  params JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','pending','running','succeeded','failed','cancelled','timed_out')),
  progress SMALLINT NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  message TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL,
  -- No foreign key: history must survive user removal.
  requested_by_user_id UUID,
  idempotency_key TEXT CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 128),
  timeout_seconds INT NOT NULL CHECK (timeout_seconds > 0),
  attempt INT NOT NULL DEFAULT 1 CHECK (attempt >= 1),
  retry_of UUID REFERENCES operation_jobs(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  dispatched_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  -- Queue expiry while queued; execution deadline once dispatched.
  deadline_at TIMESTAMPTZ NOT NULL,
  cancel_requested_at TIMESTAMPTZ,
  cancel_requested_by TEXT NOT NULL DEFAULT '',
  output_summary TEXT NOT NULL DEFAULT '',
  result JSONB,
  error TEXT NOT NULL DEFAULT '',
  CHECK ((status IN ('succeeded','failed','cancelled','timed_out')) = (completed_at IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS operation_jobs_idempotency_idx
  ON operation_jobs(server_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS operation_jobs_server_created_idx ON operation_jobs(server_id, created_at DESC);
CREATE INDEX IF NOT EXISTS operation_jobs_active_idx
  ON operation_jobs(server_id, status, created_at) WHERE status IN ('queued','pending','running');
CREATE INDEX IF NOT EXISTS operation_jobs_deadline_idx
  ON operation_jobs(deadline_at) WHERE status IN ('queued','pending','running');

-- Timeline of every status change, progress update and cancellation request.
CREATE TABLE IF NOT EXISTS operation_events (
  id BIGSERIAL PRIMARY KEY,
  operation_id UUID NOT NULL REFERENCES operation_jobs(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  kind TEXT NOT NULL CHECK (kind IN ('status','progress','cancel_requested')),
  status TEXT,
  progress SMALLINT,
  message TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS operation_events_op_idx ON operation_events(operation_id, id);

-- Audit and operation timelines are append-only for the application role.
-- (A database superuser can still bypass triggers; restrict that role.)
CREATE OR REPLACE FUNCTION server_admin_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;

DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events;
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION server_admin_append_only();
DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events;
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION server_admin_append_only();

-- Operation events may only disappear together with their operation
-- (server removal cascades), never be rewritten.
DROP TRIGGER IF EXISTS operation_events_append_only ON operation_events;
CREATE TRIGGER operation_events_append_only BEFORE UPDATE ON operation_events
  FOR EACH ROW EXECUTE FUNCTION server_admin_append_only();

CREATE INDEX IF NOT EXISTS audit_events_operation_idx
  ON audit_events((metadata->>'operation_id')) WHERE metadata ? 'operation_id';
