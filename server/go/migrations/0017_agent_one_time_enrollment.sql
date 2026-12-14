-- Short-lived single-use enrollment tokens exchanged by agents for long-lived credentials.
CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
  id UUID PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS agent_enrollment_tokens_server_idx ON agent_enrollment_tokens(server_id);
CREATE INDEX IF NOT EXISTS agent_enrollment_tokens_expires_idx ON agent_enrollment_tokens(expires_at);
