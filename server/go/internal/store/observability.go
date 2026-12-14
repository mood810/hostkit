package store

// Phase 9: notification channels and external observability integrations.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// NotificationChannel delivers alert notifications.
type NotificationChannel struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Config    json.RawMessage `json:"config_json"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
}

// ObservabilityIntegration is an external monitoring endpoint.
type ObservabilityIntegration struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	URL           string          `json:"url"`
	APIToken      string          `json:"api_token,omitempty"`
	HasToken      bool            `json:"has_token"`
	Config        json.RawMessage `json:"config_json"`
	Enabled       bool            `json:"enabled"`
	HealthStatus  string          `json:"health_status"`
	LastCheckedAt *time.Time      `json:"last_checked_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
}

func jsonOrEmpty(b json.RawMessage) []byte {
	if len(b) == 0 {
		return []byte("{}")
	}
	return b
}

// ListNotificationChannels returns every channel.
func (s *Store) ListNotificationChannels(ctx context.Context) ([]NotificationChannel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,type,config_json,enabled,created_at FROM notification_channels ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		var cfg []byte
		if err := rows.Scan(&c.ID, &c.Name, &c.Type, &cfg, &c.Enabled, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Config = cfg
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetNotificationChannel returns one channel.
func (s *Store) GetNotificationChannel(ctx context.Context, id string) (NotificationChannel, error) {
	var c NotificationChannel
	var cfg []byte
	err := s.DB.QueryRowContext(ctx, `SELECT id,name,type,config_json,enabled,created_at FROM notification_channels WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.Type, &cfg, &c.Enabled, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.Config = cfg
	return c, err
}

// CreateNotificationChannel inserts a channel.
func (s *Store) CreateNotificationChannel(ctx context.Context, ch *NotificationChannel) error {
	return s.DB.QueryRowContext(ctx, `INSERT INTO notification_channels(name,type,config_json,enabled) VALUES($1,$2,$3,$4) RETURNING id,created_at`,
		ch.Name, ch.Type, jsonOrEmpty(ch.Config), ch.Enabled).Scan(&ch.ID, &ch.CreatedAt)
}

// UpdateNotificationChannel updates a channel.
func (s *Store) UpdateNotificationChannel(ctx context.Context, ch *NotificationChannel) error {
	err := s.DB.QueryRowContext(ctx, `UPDATE notification_channels SET name=$2,type=$3,config_json=$4,enabled=$5 WHERE id=$1 RETURNING created_at`,
		ch.ID, ch.Name, ch.Type, jsonOrEmpty(ch.Config), ch.Enabled).Scan(&ch.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// DeleteNotificationChannel removes a channel.
func (s *Store) DeleteNotificationChannel(ctx context.Context, id string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id))
}

const obsCols = `id,name,type,url,COALESCE(api_token,''),config_json,enabled,health_status,last_checked_at,created_at`

func scanObs(r scanner) (ObservabilityIntegration, error) {
	var o ObservabilityIntegration
	var cfg []byte
	var lc sql.NullTime
	err := r.Scan(&o.ID, &o.Name, &o.Type, &o.URL, &o.APIToken, &cfg, &o.Enabled, &o.HealthStatus, &lc, &o.CreatedAt)
	o.Config = cfg
	o.HasToken = o.APIToken != ""
	if lc.Valid {
		o.LastCheckedAt = &lc.Time
	}
	return o, err
}

// ListObservabilityIntegrations returns every integration (tokens included;
// handlers must redact them before responding).
func (s *Store) ListObservabilityIntegrations(ctx context.Context) ([]ObservabilityIntegration, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+obsCols+` FROM observability_integrations ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ObservabilityIntegration{}
	for rows.Next() {
		o, err := scanObs(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetObservabilityIntegration returns one integration.
func (s *Store) GetObservabilityIntegration(ctx context.Context, id string) (ObservabilityIntegration, error) {
	o, err := scanObs(s.DB.QueryRowContext(ctx, `SELECT `+obsCols+` FROM observability_integrations WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, err
}

// UpsertObservabilityIntegration creates (empty ID) or updates an integration.
// An empty APIToken on update keeps the stored token.
func (s *Store) UpsertObservabilityIntegration(ctx context.Context, o *ObservabilityIntegration) error {
	if o.ID == "" {
		return s.DB.QueryRowContext(ctx, `INSERT INTO observability_integrations(name,type,url,api_token,config_json,enabled)
			VALUES($1,$2,$3,$4,$5,$6) RETURNING id,health_status,created_at`,
			o.Name, o.Type, o.URL, o.APIToken, jsonOrEmpty(o.Config), o.Enabled).Scan(&o.ID, &o.HealthStatus, &o.CreatedAt)
	}
	err := s.DB.QueryRowContext(ctx, `UPDATE observability_integrations SET name=$2,type=$3,url=$4,
		api_token=CASE WHEN $5='' THEN api_token ELSE $5 END, config_json=$6, enabled=$7 WHERE id=$1 RETURNING health_status,created_at`,
		o.ID, o.Name, o.Type, o.URL, o.APIToken, jsonOrEmpty(o.Config), o.Enabled).Scan(&o.HealthStatus, &o.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// DeleteObservabilityIntegration removes an integration.
func (s *Store) DeleteObservabilityIntegration(ctx context.Context, id string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `DELETE FROM observability_integrations WHERE id=$1`, id))
}

// UpdateObservabilityHealth records a health check result.
func (s *Store) UpdateObservabilityHealth(ctx context.Context, id, status string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE observability_integrations SET health_status=$2, last_checked_at=now() WHERE id=$1`, id, status))
}
