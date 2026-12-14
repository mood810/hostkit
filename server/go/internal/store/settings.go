package store

// Phase 5: per-server settings and reboot/shutdown lifecycle records.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ServerSettings are the operator-editable properties of a server.
type ServerSettings struct {
	ServerID                 string     `json:"server_id"`
	Name                     string     `json:"name"`
	Tags                     []string   `json:"tags"`
	Environment              string     `json:"environment"`
	Description              string     `json:"description"`
	Notes                    string     `json:"notes"`
	TelemetryIntervalSeconds int        `json:"telemetry_interval_seconds"`
	AgentLogLevel            string     `json:"agent_log_level"`
	CPUAlertPercent          int        `json:"cpu_alert_percent"`
	MemoryAlertPercent       int        `json:"memory_alert_percent"`
	DiskAlertPercent         int        `json:"disk_alert_percent"`
	SettingsUpdatedAt        *time.Time `json:"settings_updated_at,omitempty"`

	Hostname          string   `json:"hostname"`
	Purpose           string   `json:"purpose"`
	ServerGroup       string   `json:"server_group"`
	Provider          string   `json:"provider"`
	Location          string   `json:"location"`
	ExtraIPs          []string `json:"extra_ips"`
	Timezone          string   `json:"timezone"`
	FileRoots         []string `json:"file_roots"`
	Restrictions      []string `json:"restrictions"`
	MaintenanceWindow string   `json:"maintenance_window"`
	BackupPreference  string   `json:"backup_preference"`
}

const settingsCols = `id,name,tags,environment,description,notes,telemetry_interval_seconds,agent_log_level,cpu_alert_percent,memory_alert_percent,disk_alert_percent,settings_updated_at,display_hostname,purpose,server_group,provider,location,extra_ips,timezone,file_roots,restrictions,maintenance_window,backup_preference`

func scanSettings(row scanner) (ServerSettings, error) {
	var s ServerSettings
	var tags, ips, roots, restr []byte
	err := row.Scan(&s.ServerID, &s.Name, &tags, &s.Environment, &s.Description, &s.Notes, &s.TelemetryIntervalSeconds,
		&s.AgentLogLevel, &s.CPUAlertPercent, &s.MemoryAlertPercent, &s.DiskAlertPercent, &s.SettingsUpdatedAt,
		&s.Hostname, &s.Purpose, &s.ServerGroup, &s.Provider, &s.Location, &ips, &s.Timezone, &roots, &restr,
		&s.MaintenanceWindow, &s.BackupPreference)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, err
	}
	s.Tags = []string{}
	_ = json.Unmarshal(tags, &s.Tags)
	s.ExtraIPs, s.FileRoots, s.Restrictions = []string{}, []string{}, []string{}
	_ = json.Unmarshal(ips, &s.ExtraIPs)
	_ = json.Unmarshal(roots, &s.FileRoots)
	_ = json.Unmarshal(restr, &s.Restrictions)
	return s, nil
}

// GetServerSettings returns the settings of a server.
func (s *Store) GetServerSettings(ctx context.Context, serverID string) (ServerSettings, error) {
	return scanSettings(s.DB.QueryRowContext(ctx, `SELECT `+settingsCols+` FROM servers WHERE id=$1`, serverID))
}

// UpdateServerSettings stores validated settings and audits the change.
func (s *Store) UpdateServerSettings(ctx context.Context, in ServerSettings, actor string, changed []string) (ServerSettings, error) {
	tags, _ := json.Marshal(in.Tags)
	ips, _ := json.Marshal(nonNil(in.ExtraIPs))
	roots, _ := json.Marshal(nonNil(in.FileRoots))
	restr, _ := json.Marshal(nonNil(in.Restrictions))
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return in, err
	}
	defer tx.Rollback()
	out, err := scanSettings(tx.QueryRowContext(ctx, `UPDATE servers SET name=$2,tags=$3,environment=$4,description=$5,notes=$6,
telemetry_interval_seconds=$7,agent_log_level=$8,cpu_alert_percent=$9,memory_alert_percent=$10,disk_alert_percent=$11,settings_updated_at=now(),
display_hostname=$12,purpose=$13,server_group=$14,provider=$15,location=$16,extra_ips=$17,timezone=$18,file_roots=$19,restrictions=$20,
maintenance_window=$21,backup_preference=$22
WHERE id=$1 RETURNING `+settingsCols, in.ServerID, in.Name, tags, in.Environment, in.Description, in.Notes,
		in.TelemetryIntervalSeconds, in.AgentLogLevel, in.CPUAlertPercent, in.MemoryAlertPercent, in.DiskAlertPercent,
		in.Hostname, in.Purpose, in.ServerGroup, in.Provider, in.Location, ips, in.Timezone, roots, restr,
		in.MaintenanceWindow, in.BackupPreference))
	if err != nil {
		return out, err
	}
	if err := auditExec(ctx, tx, actor, "server.settings_updated", in.ServerID, map[string]any{"fields": changed}); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// DeleteServer removes a server and (by cascade) all of its data.
func (s *Store) DeleteServer(ctx context.Context, serverID, actor, name string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM servers WHERE id=$1`, serverID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	// audit_events.server_id has no foreign key, so the record survives.
	if err := auditExec(ctx, tx, actor, "server.deleted", serverID, map[string]any{"name": name}); err != nil {
		return err
	}
	return tx.Commit()
}

// RebootEvent tracks one reboot/shutdown from request to verified result.
type RebootEvent struct {
	ID             string     `json:"id"`
	ServerID       string     `json:"server_id"`
	Type           string     `json:"type"`
	Reason         string     `json:"reason"`
	InitiatedBy    string     `json:"initiated_by"`
	OperationID    *string    `json:"operation_id,omitempty"`
	DelaySeconds   int        `json:"delay_seconds"`
	Status         string     `json:"status"`
	Phase          string     `json:"phase"`
	Message        string     `json:"message"`
	BootTimeBefore *time.Time `json:"boot_time_before,omitempty"`
	BootTimeAfter  *time.Time `json:"boot_time_after,omitempty"`
	ScheduledFor   *time.Time `json:"scheduled_for,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	OfflineAt      *time.Time `json:"offline_at,omitempty"`
	ReconnectedAt  *time.Time `json:"reconnected_at,omitempty"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

const rebootCols = `id,server_id,type,reason,initiated_by,operation_id,delay_seconds,status,phase,message,boot_time_before,boot_time_after,scheduled_for,created_at,updated_at,offline_at,reconnected_at,completed_at`

func scanReboot(row scanner) (RebootEvent, error) {
	var e RebootEvent
	err := row.Scan(&e.ID, &e.ServerID, &e.Type, &e.Reason, &e.InitiatedBy, &e.OperationID, &e.DelaySeconds, &e.Status, &e.Phase, &e.Message,
		&e.BootTimeBefore, &e.BootTimeAfter, &e.ScheduledFor, &e.CreatedAt, &e.UpdatedAt, &e.OfflineAt, &e.ReconnectedAt, &e.CompletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	return e, err
}

// CreateRebootEvent records a new reboot/shutdown request.
func (s *Store) CreateRebootEvent(ctx context.Context, e RebootEvent) (RebootEvent, error) {
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	return scanReboot(s.DB.QueryRowContext(ctx, `INSERT INTO server_reboot_events(id,server_id,type,reason,initiated_by,operation_id,delay_seconds,status,phase,message,boot_time_before,scheduled_for)
VALUES($1,$2,$3,$4,$5,$6,$7,'pending','dispatched',$8,$9,$10) RETURNING `+rebootCols,
		e.ID, e.ServerID, e.Type, e.Reason, e.InitiatedBy, e.OperationID, e.DelaySeconds, e.Message, e.BootTimeBefore, e.ScheduledFor))
}

// ListRebootEvents returns the most recent events of a server.
func (s *Store) ListRebootEvents(ctx context.Context, serverID string, limit int) ([]RebootEvent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+rebootCols+` FROM server_reboot_events WHERE server_id=$1 ORDER BY created_at DESC LIMIT $2`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RebootEvent{}
	for rows.Next() {
		e, err := scanReboot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ActiveRebootEvents returns events that still need lifecycle tracking.
func (s *Store) ActiveRebootEvents(ctx context.Context) ([]RebootEvent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+rebootCols+` FROM server_reboot_events WHERE status IN ('pending','rebooting','verifying') ORDER BY created_at LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RebootEvent{}
	for rows.Next() {
		e, err := scanReboot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateRebootEvent persists a lifecycle transition.
func (s *Store) UpdateRebootEvent(ctx context.Context, e RebootEvent) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE server_reboot_events SET status=$2,phase=$3,message=$4,boot_time_before=$5,boot_time_after=$6,
scheduled_for=$7,offline_at=$8,reconnected_at=$9,completed_at=$10,updated_at=now() WHERE id=$1`,
		e.ID, e.Status, e.Phase, e.Message, e.BootTimeBefore, e.BootTimeAfter, e.ScheduledFor, e.OfflineAt, e.ReconnectedAt, e.CompletedAt)
	return err
}

// ServerLiveness is the heartbeat state the reboot tracker relies on.
type ServerLiveness struct {
	LastSeen *time.Time
	BootTime *time.Time
	Interval int
}

// GetServerLiveness reads last heartbeat and reported boot time.
func (s *Store) GetServerLiveness(ctx context.Context, serverID string) (ServerLiveness, error) {
	var l ServerLiveness
	err := s.DB.QueryRowContext(ctx, `SELECT last_seen,boot_time,telemetry_interval_seconds FROM servers WHERE id=$1`, serverID).Scan(&l.LastSeen, &l.BootTime, &l.Interval)
	if errors.Is(err, sql.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}

// AgentSettings returns the settings pushed to the agent with heartbeats.
func (s *Store) AgentSettings(ctx context.Context, serverID string) (interval int, logLevel string, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT telemetry_interval_seconds,agent_log_level FROM servers WHERE id=$1`, serverID).Scan(&interval, &logLevel)
	return
}

// LatestOperationAfter returns the status of the newest operation of a type
// created after a point in time ("" when there is none).
func (s *Store) LatestOperationAfter(ctx context.Context, serverID, typ string, after time.Time) (string, error) {
	var st string
	err := s.DB.QueryRowContext(ctx, `SELECT status FROM operations WHERE server_id=$1 AND type=$2 AND created_at>$3 ORDER BY created_at DESC LIMIT 1`, serverID, typ, after).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return st, err
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
