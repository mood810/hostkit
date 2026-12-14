package store

// Per-server notification channels and alert threshold overrides.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ServerChannel is one notification delivery channel.
type ServerChannel struct {
	Type    string            `json:"type"`
	Enabled bool              `json:"enabled"`
	Config  map[string]string `json:"config"`
	// SecretsSet marks which secret fields hold a stored value (responses only).
	SecretsSet map[string]bool `json:"secrets_set,omitempty"`
}

// ServerEvents selects which event classes are delivered.
type ServerEvents struct {
	Critical  bool `json:"critical"`
	Warning   bool `json:"warning"`
	Backups   bool `json:"backups"`
	Lifecycle bool `json:"lifecycle"`
	Reports   bool `json:"reports"`
}

// ServerNotifications is the per-server notification configuration.
type ServerNotifications struct {
	ServerID      uuid.UUID       `json:"server_id"`
	InheritGlobal bool            `json:"inherit_global"`
	Channels      []ServerChannel `json:"channels"`
	Events        ServerEvents    `json:"events"`
	UpdatedAt     *time.Time      `json:"updated_at,omitempty"`
}

// ServerAlertRules are per-server alert threshold overrides.
type ServerAlertRules struct {
	ServerID            uuid.UUID  `json:"server_id"`
	InheritGlobal       bool       `json:"inherit_global"`
	CPUWarningPct       float64    `json:"cpu_warning_pct"`
	CPUCriticalPct      float64    `json:"cpu_critical_pct"`
	CPUDurationSec      int        `json:"cpu_duration_sec"`
	MemoryWarningPct    float64    `json:"memory_warning_pct"`
	MemoryCriticalPct   float64    `json:"memory_critical_pct"`
	DiskWarningPct      float64    `json:"disk_warning_pct"`
	DiskCriticalPct     float64    `json:"disk_critical_pct"`
	DiskMinFreeGB       float64    `json:"disk_min_free_gb"`
	HeartbeatTimeoutSec int        `json:"heartbeat_timeout_sec"`
	WatchdogServices    []string   `json:"watchdog_services"`
	SilencedUntil       *time.Time `json:"silenced_until"`
	UpdatedAt           *time.Time `json:"updated_at,omitempty"`
}

// DefaultServerNotifications returns the configuration used when no row exists.
func DefaultServerNotifications(id uuid.UUID) *ServerNotifications {
	return &ServerNotifications{ServerID: id, InheritGlobal: true, Channels: []ServerChannel{},
		Events: ServerEvents{Critical: true, Warning: true, Backups: true, Lifecycle: true}}
}

// DefaultServerAlertRules returns the thresholds used when no row exists.
func DefaultServerAlertRules(id uuid.UUID) *ServerAlertRules {
	return &ServerAlertRules{ServerID: id, InheritGlobal: true, CPUWarningPct: 80, CPUCriticalPct: 95, CPUDurationSec: 180,
		MemoryWarningPct: 85, MemoryCriticalPct: 95, DiskWarningPct: 85, DiskCriticalPct: 92, DiskMinFreeGB: 5,
		HeartbeatTimeoutSec: 120, WatchdogServices: []string{}}
}

func (s *Store) GetServerNotifications(ctx context.Context, serverID uuid.UUID) (*ServerNotifications, error) {
	n := DefaultServerNotifications(serverID)
	var ch, ev []byte
	err := s.DB.QueryRowContext(ctx, `SELECT inherit_global,channels_json,events_json,updated_at FROM server_notifications WHERE server_id=$1`,
		serverID.String()).Scan(&n.InheritGlobal, &ch, &ev, &n.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return n, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(ch, &n.Channels)
	_ = json.Unmarshal(ev, &n.Events)
	if n.Channels == nil {
		n.Channels = []ServerChannel{}
	}
	return n, nil
}

func (s *Store) SaveServerNotifications(ctx context.Context, n *ServerNotifications) error {
	if n.Channels == nil {
		n.Channels = []ServerChannel{}
	}
	clean := make([]ServerChannel, len(n.Channels))
	for i, c := range n.Channels {
		c.SecretsSet = nil
		clean[i] = c
	}
	ch, _ := json.Marshal(clean)
	ev, _ := json.Marshal(n.Events)
	return s.DB.QueryRowContext(ctx, `INSERT INTO server_notifications (server_id,inherit_global,channels_json,events_json,updated_at)
VALUES ($1,$2,$3::jsonb,$4::jsonb,now())
ON CONFLICT (server_id) DO UPDATE SET inherit_global=EXCLUDED.inherit_global,channels_json=EXCLUDED.channels_json,
events_json=EXCLUDED.events_json,updated_at=now() RETURNING updated_at`, n.ServerID.String(), n.InheritGlobal, string(ch), string(ev)).Scan(&n.UpdatedAt)
}

func (s *Store) GetServerAlertRules(ctx context.Context, serverID uuid.UUID) (*ServerAlertRules, error) {
	r := DefaultServerAlertRules(serverID)
	var svc []byte
	err := s.DB.QueryRowContext(ctx, `SELECT inherit_global,cpu_warning_pct,cpu_critical_pct,cpu_duration_sec,memory_warning_pct,
memory_critical_pct,disk_warning_pct,disk_critical_pct,disk_min_free_gb,heartbeat_timeout_sec,array_to_json(watchdog_services),
CASE WHEN silenced_until > now() THEN silenced_until END,updated_at FROM server_alert_rules WHERE server_id=$1`, serverID.String()).Scan(
		&r.InheritGlobal, &r.CPUWarningPct, &r.CPUCriticalPct, &r.CPUDurationSec, &r.MemoryWarningPct, &r.MemoryCriticalPct,
		&r.DiskWarningPct, &r.DiskCriticalPct, &r.DiskMinFreeGB, &r.HeartbeatTimeoutSec, &svc, &r.SilencedUntil, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(svc, &r.WatchdogServices)
	if r.WatchdogServices == nil {
		r.WatchdogServices = []string{}
	}
	return r, nil
}

// SaveServerAlertRules upserts thresholds. silenced_until is managed only by SilenceServerAlerts.
func (s *Store) SaveServerAlertRules(ctx context.Context, r *ServerAlertRules) error {
	if r.WatchdogServices == nil {
		r.WatchdogServices = []string{}
	}
	svc, _ := json.Marshal(r.WatchdogServices)
	return s.DB.QueryRowContext(ctx, `INSERT INTO server_alert_rules (server_id,inherit_global,cpu_warning_pct,cpu_critical_pct,cpu_duration_sec,
memory_warning_pct,memory_critical_pct,disk_warning_pct,disk_critical_pct,disk_min_free_gb,heartbeat_timeout_sec,watchdog_services,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,ARRAY(SELECT jsonb_array_elements_text($12::jsonb)),now())
ON CONFLICT (server_id) DO UPDATE SET inherit_global=EXCLUDED.inherit_global,cpu_warning_pct=EXCLUDED.cpu_warning_pct,
cpu_critical_pct=EXCLUDED.cpu_critical_pct,cpu_duration_sec=EXCLUDED.cpu_duration_sec,memory_warning_pct=EXCLUDED.memory_warning_pct,
memory_critical_pct=EXCLUDED.memory_critical_pct,disk_warning_pct=EXCLUDED.disk_warning_pct,disk_critical_pct=EXCLUDED.disk_critical_pct,
disk_min_free_gb=EXCLUDED.disk_min_free_gb,heartbeat_timeout_sec=EXCLUDED.heartbeat_timeout_sec,watchdog_services=EXCLUDED.watchdog_services,
updated_at=now() RETURNING CASE WHEN silenced_until > now() THEN silenced_until END,updated_at`,
		r.ServerID.String(), r.InheritGlobal, r.CPUWarningPct, r.CPUCriticalPct, r.CPUDurationSec, r.MemoryWarningPct, r.MemoryCriticalPct,
		r.DiskWarningPct, r.DiskCriticalPct, r.DiskMinFreeGB, r.HeartbeatTimeoutSec, string(svc)).Scan(&r.SilencedUntil, &r.UpdatedAt)
}

// SilenceServerAlerts mutes alerts for durationMinutes; 0 clears the silence.
func (s *Store) SilenceServerAlerts(ctx context.Context, serverID uuid.UUID, durationMinutes int) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO server_alert_rules (server_id,silenced_until,updated_at)
VALUES ($1, CASE WHEN $2::int > 0 THEN now() + make_interval(mins => $2::int) END, now())
ON CONFLICT (server_id) DO UPDATE SET silenced_until=EXCLUDED.silenced_until,updated_at=now()`, serverID.String(), durationMinutes)
	return err
}
