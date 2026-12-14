package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// SetAgentToken stores the hash of a newly issued agent credential, which
// replaces (and thereby invalidates) any previous one. It returns ErrNotFound
// when the server does not exist.
func (s *Store) SetAgentToken(ctx context.Context, serverID, hash string, now time.Time) error {
	r, err := s.DB.ExecContext(ctx, `UPDATE servers SET agent_token_hash=$1, agent_token_created_at=$3, agent_token_revoked_at=NULL, status=CASE WHEN last_seen IS NULL THEN 'pending' ELSE status END WHERE id=$2`, hash, serverID, now)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateOneTimeEnrollmentToken stores a hashed single-use enrollment token with an expiry timestamp.
func (s *Store) CreateOneTimeEnrollmentToken(ctx context.Context, id, serverID, tokenHash string, expiresAt, now time.Time) error {
	var exists bool
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1)`, serverID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO agent_enrollment_tokens (id, server_id, token_hash, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5)
	`, id, serverID, tokenHash, expiresAt, now)
	return err
}

// ConsumeOneTimeEnrollmentToken atomically redeems a single-use enrollment token,
// returning the associated server ID and storing the hash of the freshly minted agent token.
func (s *Store) ConsumeOneTimeEnrollmentToken(ctx context.Context, enrollmentTokenHash, newAgentTokenHash string, now time.Time) (string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var serverID string
	err = tx.QueryRowContext(ctx, `
		UPDATE agent_enrollment_tokens
		SET used_at = $2
		WHERE token_hash = $1
		  AND used_at IS NULL
		  AND expires_at > $2
		RETURNING server_id::text
	`, enrollmentTokenHash, now).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE servers
		SET agent_token_hash = $1,
		    agent_token_created_at = $3,
		    agent_token_revoked_at = NULL,
		    status = CASE WHEN last_seen IS NULL THEN 'pending' ELSE status END
		WHERE id = $2
	`, newAgentTokenHash, serverID, now)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return serverID, nil
}

// RevokeAgentToken removes the stored credential so the agent can no longer
// report. It returns ErrNotFound when the server does not exist.
func (s *Store) RevokeAgentToken(ctx context.Context, serverID string, now time.Time) error {
	r, err := s.DB.ExecContext(ctx, `UPDATE servers SET agent_token_hash=NULL, agent_token_revoked_at=$2 WHERE id=$1`, serverID, now)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AgentCredential describes the credential state of a server, never the secret.
type AgentCredential struct {
	Configured bool       `json:"configured"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// AgentCredentialState returns whether a server has an active agent credential.
func (s *Store) AgentCredentialState(ctx context.Context, serverID string) (AgentCredential, error) {
	var c AgentCredential
	err := s.DB.QueryRowContext(ctx, `SELECT agent_token_hash IS NOT NULL, agent_token_created_at, agent_token_revoked_at FROM servers WHERE id=$1`, serverID).
		Scan(&c.Configured, &c.CreatedAt, &c.RevokedAt)
	return c, err
}

// Audit appends an audit event. Failures are returned so callers can log
// them; they never block the audited action from being reported.
func (s *Store) Audit(ctx context.Context, actor, action, serverID string, meta map[string]any) error {
	if meta == nil {
		meta = map[string]any{}
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	var sid any
	if serverID != "" {
		sid = serverID
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO audit_events(actor,action,server_id,metadata) VALUES($1,$2,$3,$4)`, actor, action, sid, string(b))
	return err
}
