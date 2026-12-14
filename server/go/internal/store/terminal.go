package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SSHConfig is the stored SSH target for a server. The sealed secret is only
// loaded by SSHConfigSecret and never serialised.
type SSHConfig struct {
	ServerID           string     `json:"server_id"`
	Host               string     `json:"host"`
	Port               int        `json:"port"`
	Username           string     `json:"username"`
	AuthMethod         string     `json:"auth_method"`
	HostKeyAlgorithm   string     `json:"host_key_algorithm,omitempty"`
	HostKeyFingerprint string     `json:"host_key_fingerprint,omitempty"`
	HostKeyTrustedBy   string     `json:"host_key_trusted_by,omitempty"`
	HostKeyTrustedAt   *time.Time `json:"host_key_trusted_at,omitempty"`
	UpdatedBy          string     `json:"updated_by"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

const sshCols = `server_id,host,port,username,auth_method,COALESCE(host_key_algorithm,''),COALESCE(host_key_fingerprint,''),COALESCE(host_key_trusted_by,''),host_key_trusted_at,updated_by,updated_at`

func scanSSH(row interface{ Scan(...any) error }, extra ...any) (SSHConfig, error) {
	var c SSHConfig
	dst := []any{&c.ServerID, &c.Host, &c.Port, &c.Username, &c.AuthMethod, &c.HostKeyAlgorithm, &c.HostKeyFingerprint, &c.HostKeyTrustedBy, &c.HostKeyTrustedAt, &c.UpdatedBy, &c.UpdatedAt}
	err := row.Scan(append(dst, extra...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// GetSSHConfig returns the SSH target without its secret.
func (s *Store) GetSSHConfig(ctx context.Context, serverID string) (SSHConfig, error) {
	return scanSSH(s.DB.QueryRowContext(ctx, `SELECT `+sshCols+` FROM server_ssh_config WHERE server_id=$1`, serverID))
}

// SSHConfigSecret returns the SSH target together with its sealed secret.
func (s *Store) SSHConfigSecret(ctx context.Context, serverID string) (SSHConfig, []byte, error) {
	var sealed []byte
	c, err := scanSSH(s.DB.QueryRowContext(ctx, `SELECT `+sshCols+`,secret_ciphertext FROM server_ssh_config WHERE server_id=$1`, serverID), &sealed)
	return c, sealed, err
}

// UpsertSSHConfig stores the target. A nil sealed secret keeps the existing
// one. Changing host or port clears the pinned host key (it must be re-pinned).
func (s *Store) UpsertSSHConfig(ctx context.Context, c SSHConfig, sealed []byte, actor string) (SSHConfig, error) {
	if sealed == nil {
		row := s.DB.QueryRowContext(ctx, `UPDATE server_ssh_config SET
 host_key_algorithm=CASE WHEN host=$2 AND port=$3 THEN host_key_algorithm END,
 host_key_fingerprint=CASE WHEN host=$2 AND port=$3 THEN host_key_fingerprint END,
 host_key_trusted_by=CASE WHEN host=$2 AND port=$3 THEN host_key_trusted_by END,
 host_key_trusted_at=CASE WHEN host=$2 AND port=$3 THEN host_key_trusted_at END,
 host=$2,port=$3,username=$4,auth_method=$5,updated_by=$6,updated_at=now()
 WHERE server_id=$1 RETURNING `+sshCols, c.ServerID, c.Host, c.Port, c.Username, c.AuthMethod, actor)
		return scanSSH(row)
	}
	row := s.DB.QueryRowContext(ctx, `INSERT INTO server_ssh_config (server_id,host,port,username,auth_method,secret_ciphertext,updated_by)
 VALUES ($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT (server_id) DO UPDATE SET
 host_key_algorithm=CASE WHEN server_ssh_config.host=EXCLUDED.host AND server_ssh_config.port=EXCLUDED.port THEN server_ssh_config.host_key_algorithm END,
 host_key_fingerprint=CASE WHEN server_ssh_config.host=EXCLUDED.host AND server_ssh_config.port=EXCLUDED.port THEN server_ssh_config.host_key_fingerprint END,
 host_key_trusted_by=CASE WHEN server_ssh_config.host=EXCLUDED.host AND server_ssh_config.port=EXCLUDED.port THEN server_ssh_config.host_key_trusted_by END,
 host_key_trusted_at=CASE WHEN server_ssh_config.host=EXCLUDED.host AND server_ssh_config.port=EXCLUDED.port THEN server_ssh_config.host_key_trusted_at END,
 host=EXCLUDED.host,port=EXCLUDED.port,username=EXCLUDED.username,auth_method=EXCLUDED.auth_method,
 secret_ciphertext=EXCLUDED.secret_ciphertext,updated_by=EXCLUDED.updated_by,updated_at=now()
 RETURNING `+sshCols, c.ServerID, c.Host, c.Port, c.Username, c.AuthMethod, sealed, actor)
	return scanSSH(row)
}

// DeleteSSHConfig removes the target and its sealed credential.
func (s *Store) DeleteSSHConfig(ctx context.Context, serverID string) error {
	r, err := s.DB.ExecContext(ctx, `DELETE FROM server_ssh_config WHERE server_id=$1`, serverID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PinHostKey records an operator-approved host key. Passing an empty
// fingerprint revokes trust.
func (s *Store) PinHostKey(ctx context.Context, serverID, algorithm, fingerprint, actor string) (SSHConfig, error) {
	row := s.DB.QueryRowContext(ctx, `UPDATE server_ssh_config SET host_key_algorithm=NULLIF($2,''),host_key_fingerprint=NULLIF($3,''),
 host_key_trusted_by=NULLIF($4,''),host_key_trusted_at=CASE WHEN $3='' THEN NULL ELSE now() END,updated_at=now()
 WHERE server_id=$1 RETURNING `+sshCols, serverID, algorithm, fingerprint, actor)
	return scanSSH(row)
}

// CreateTerminalTicket stores a single-use WebSocket ticket hash.
func (s *Store) CreateTerminalTicket(ctx context.Context, hash, serverID, actor string, expires time.Time) error {
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM terminal_tickets WHERE expires_at < now() - interval '1 hour'`)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO terminal_tickets (ticket_hash,server_id,actor,expires_at) VALUES ($1,$2,$3,$4)`, hash, serverID, actor, expires)
	return err
}

// ConsumeTerminalTicket atomically marks a ticket used and returns its actor.
// It fails for unknown, expired, reused or cross-server tickets.
func (s *Store) ConsumeTerminalTicket(ctx context.Context, hash, serverID string) (string, error) {
	var actor string
	err := s.DB.QueryRowContext(ctx, `UPDATE terminal_tickets SET used_at=now()
 WHERE ticket_hash=$1 AND server_id=$2 AND used_at IS NULL AND expires_at > now() RETURNING actor`, hash, serverID).Scan(&actor)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return actor, err
}

// TerminalSession is session metadata. Keystrokes and output are never stored.
type TerminalSession struct {
	ID         string     `json:"id"`
	ServerID   string     `json:"server_id"`
	Actor      string     `json:"actor"`
	RemoteAddr string     `json:"remote_addr"`
	StartedAt  time.Time  `json:"started_at"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	EndReason  string     `json:"end_reason,omitempty"`
	BytesIn    int64      `json:"bytes_in"`
	BytesOut   int64      `json:"bytes_out"`
}

// StartTerminalSession records a new session.
func (s *Store) StartTerminalSession(ctx context.Context, id, serverID, actor, remote string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO terminal_sessions (id,server_id,actor,remote_addr) VALUES ($1,$2,$3,$4)`, id, serverID, actor, remote)
	return err
}

// EndTerminalSession closes a session record.
func (s *Store) EndTerminalSession(ctx context.Context, id, reason string, in, out int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE terminal_sessions SET ended_at=now(),end_reason=$2,bytes_in=$3,bytes_out=$4 WHERE id=$1 AND ended_at IS NULL`, id, reason, in, out)
	return err
}

// CloseOrphanTerminalSessions marks sessions left open by a crashed process.
func (s *Store) CloseOrphanTerminalSessions(ctx context.Context, olderThan time.Duration) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE terminal_sessions SET ended_at=now(),end_reason='orphaned' WHERE ended_at IS NULL AND started_at < $1`, time.Now().Add(-olderThan))
	return err
}

// ListTerminalSessions returns recent sessions for a server.
func (s *Store) ListTerminalSessions(ctx context.Context, serverID string, limit int) ([]TerminalSession, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,server_id,actor,remote_addr,started_at,ended_at,COALESCE(end_reason,''),bytes_in,bytes_out
 FROM terminal_sessions WHERE server_id=$1 ORDER BY started_at DESC LIMIT $2`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TerminalSession{}
	for rows.Next() {
		var t TerminalSession
		if err := rows.Scan(&t.ID, &t.ServerID, &t.Actor, &t.RemoteAddr, &t.StartedAt, &t.EndedAt, &t.EndReason, &t.BytesIn, &t.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
