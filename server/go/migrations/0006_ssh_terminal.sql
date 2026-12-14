-- Phase 3: SSH broker and web terminal.

-- Per-server SSH target. The credential is sealed with AES-256-GCM using
-- SSH_CREDENTIAL_KEY (never stored or returned in plaintext). The host key is
-- pinned explicitly by an operator; connections fail closed until it is.
CREATE TABLE IF NOT EXISTS server_ssh_config (
  server_id UUID PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
  username TEXT NOT NULL,
  auth_method TEXT NOT NULL CHECK (auth_method IN ('password','private_key')),
  secret_ciphertext BYTEA NOT NULL,
  host_key_algorithm TEXT,
  host_key_fingerprint TEXT,
  host_key_trusted_by TEXT,
  host_key_trusted_at TIMESTAMPTZ,
  updated_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Short-lived, single-use tickets that authorise one WebSocket upgrade.
-- Only the peppered hash is stored.
CREATE TABLE IF NOT EXISTS terminal_tickets (
  ticket_hash TEXT PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS terminal_tickets_expires_idx ON terminal_tickets(expires_at);

-- One row per interactive session (metadata only; keystrokes are not stored).
CREATE TABLE IF NOT EXISTS terminal_sessions (
  id UUID PRIMARY KEY,
  server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  actor TEXT NOT NULL,
  remote_addr TEXT NOT NULL DEFAULT '',
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at TIMESTAMPTZ,
  end_reason TEXT,
  bytes_in BIGINT NOT NULL DEFAULT 0,
  bytes_out BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS terminal_sessions_server_idx ON terminal_sessions(server_id, started_at DESC);
