package store

// Phase 9: alert rules and alert instances.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Alert is one raised alert.
type Alert struct {
	ID              string     `json:"id"`
	ServerID        *string    `json:"server_id,omitempty"`
	ServerName      string     `json:"server_name,omitempty"`
	ServerHost      string     `json:"server_host,omitempty"`
	RuleID          *string    `json:"rule_id,omitempty"`
	Metric          string     `json:"metric"`
	Severity        string     `json:"severity"`
	Title           string     `json:"title"`
	Message         string     `json:"message"`
	Value           *float64   `json:"value,omitempty"`
	Threshold       *float64   `json:"threshold,omitempty"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at"`
	AcknowledgedAt  *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy  string     `json:"acknowledged_by,omitempty"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	AssignedTo      string     `json:"assigned_to,omitempty"`
	AssignedAt      *time.Time `json:"assigned_at,omitempty"`
	EscalationLevel int        `json:"escalation_level"`
	EscalatedAt     *time.Time `json:"escalated_at,omitempty"`
}

// AlertFilter narrows ListAlerts.
type AlertFilter struct {
	Status, Severity, ServerID string
	Limit, Offset              int
}

// AlertSummary counts alerts by state.
type AlertSummary struct {
	Active        int `json:"active"`
	Critical      int `json:"critical"`
	Warning       int `json:"warning"`
	Info          int `json:"info"`
	Acknowledged  int `json:"acknowledged"`
	ResolvedToday int `json:"resolved_today"`
}

// AlertRule is a threshold rule evaluated by the alert engine.
type AlertRule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Metric          string    `json:"metric"`
	Operator        string    `json:"operator"`
	Threshold       float64   `json:"threshold"`
	DurationSeconds int       `json:"duration_seconds"`
	Severity        string    `json:"severity"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
}

const alertCols = `a.id,a.server_id,COALESCE(s.name,''),COALESCE(s.host,''),a.rule_id,a.metric,a.severity,a.title,a.message,a.value,a.threshold,a.status,a.created_at,a.acknowledged_at,COALESCE(a.acknowledged_by,''),a.resolved_at,a.assigned_to,a.assigned_at,a.escalation_level,a.escalated_at`

func scanAlert(r scanner) (Alert, error) {
	var a Alert
	var sid, rid sql.NullString
	var v, t sql.NullFloat64
	var ack, res, asg, esc sql.NullTime
	err := r.Scan(&a.ID, &sid, &a.ServerName, &a.ServerHost, &rid, &a.Metric, &a.Severity, &a.Title, &a.Message, &v, &t, &a.Status, &a.CreatedAt, &ack, &a.AcknowledgedBy, &res,
		&a.AssignedTo, &asg, &a.EscalationLevel, &esc)
	if asg.Valid {
		a.AssignedAt = &asg.Time
	}
	if esc.Valid {
		a.EscalatedAt = &esc.Time
	}
	if sid.Valid {
		a.ServerID = &sid.String
	}
	if rid.Valid {
		a.RuleID = &rid.String
	}
	if v.Valid {
		a.Value = &v.Float64
	}
	if t.Valid {
		a.Threshold = &t.Float64
	}
	if ack.Valid {
		a.AcknowledgedAt = &ack.Time
	}
	if res.Valid {
		a.ResolvedAt = &res.Time
	}
	return a, err
}

// ListAlerts returns alerts newest first.
func (s *Store) ListAlerts(ctx context.Context, f AlertFilter) ([]Alert, error) {
	where := []string{"TRUE"}
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.Replace(cond, "?", "$"+strconv.Itoa(len(args)), 1))
	}
	if f.Status != "" {
		add("a.status=?", f.Status)
	}
	if f.Severity != "" {
		add("a.severity=?", f.Severity)
	}
	if f.ServerID != "" {
		add("a.server_id=?", f.ServerID)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	q := `SELECT ` + alertCols + ` FROM alerts a LEFT JOIN servers s ON s.id=a.server_id WHERE ` + strings.Join(where, " AND ") +
		` ORDER BY a.created_at DESC LIMIT ` + strconv.Itoa(f.Limit) + ` OFFSET ` + strconv.Itoa(f.Offset)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAlertSummary counts alerts by status and severity.
func (s *Store) GetAlertSummary(ctx context.Context) (AlertSummary, error) {
	var x AlertSummary
	err := s.DB.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE status='active'),
		COUNT(*) FILTER (WHERE status='active' AND severity='critical'),
		COUNT(*) FILTER (WHERE status='active' AND severity='warning'),
		COUNT(*) FILTER (WHERE status='active' AND severity='info'),
		COUNT(*) FILTER (WHERE status='acknowledged'),
		COUNT(*) FILTER (WHERE status='resolved' AND resolved_at >= date_trunc('day', now()))
		FROM alerts`).Scan(&x.Active, &x.Critical, &x.Warning, &x.Info, &x.Acknowledged, &x.ResolvedToday)
	return x, err
}

func rowsChanged(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AcknowledgeAlert marks an active alert acknowledged by username.
func (s *Store) AcknowledgeAlert(ctx context.Context, alertID, username string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE alerts SET status='acknowledged', acknowledged_at=now(), acknowledged_by=$2
		WHERE id=$1 AND status='active'`, alertID, username))
}

// ResolveAlert marks an alert resolved.
func (s *Store) ResolveAlert(ctx context.Context, alertID string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE alerts SET status='resolved', resolved_at=now()
		WHERE id=$1 AND status<>'resolved'`, alertID))
}

// CreateAlert inserts an alert unless an unresolved one exists for the same
// server and metric. It reports whether a new alert was created.
func (s *Store) CreateAlert(ctx context.Context, a *Alert) (bool, error) {
	err := s.DB.QueryRowContext(ctx, `INSERT INTO alerts(server_id,rule_id,metric,severity,title,message,value,threshold)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8
		WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE server_id IS NOT DISTINCT FROM $1::uuid AND metric=$3 AND status<>'resolved')
		RETURNING id, status, created_at`,
		a.ServerID, a.RuleID, a.Metric, a.Severity, a.Title, a.Message, a.Value, a.Threshold).Scan(&a.ID, &a.Status, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// AutoResolveAlert resolves unresolved alerts for a server and metric.
func (s *Store) AutoResolveAlert(ctx context.Context, serverID, metric string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE alerts SET status='resolved', resolved_at=now()
		WHERE server_id=$1 AND metric=$2 AND status<>'resolved'`, serverID, metric)
	return err
}

// ResolveOpenAlerts resolves unresolved alerts for a server and metric and
// returns the alerts it resolved so recoveries can be notified.
func (s *Store) ResolveOpenAlerts(ctx context.Context, serverID, metric string) ([]Alert, error) {
	rows, err := s.DB.QueryContext(ctx, `UPDATE alerts SET status='resolved', resolved_at=now()
		WHERE server_id=$1 AND metric=$2 AND status<>'resolved' RETURNING id, title, severity, metric`, serverID, metric)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		sid := serverID
		a := Alert{ServerID: &sid, Status: "resolved"}
		if err := rows.Scan(&a.ID, &a.Title, &a.Severity, &a.Metric); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAlertRules returns every rule.
func (s *Store) ListAlertRules(ctx context.Context) ([]AlertRule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,metric,operator,threshold,duration_seconds,severity,enabled,created_at FROM alert_rules ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertRule{}
	for rows.Next() {
		var r AlertRule
		if err := rows.Scan(&r.ID, &r.Name, &r.Metric, &r.Operator, &r.Threshold, &r.DurationSeconds, &r.Severity, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertAlertRule creates (empty ID) or updates a rule.
func (s *Store) UpsertAlertRule(ctx context.Context, r *AlertRule) error {
	if r.ID == "" {
		return s.DB.QueryRowContext(ctx, `INSERT INTO alert_rules(name,metric,operator,threshold,duration_seconds,severity,enabled)
			VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
			r.Name, r.Metric, r.Operator, r.Threshold, r.DurationSeconds, r.Severity, r.Enabled).Scan(&r.ID, &r.CreatedAt)
	}
	err := s.DB.QueryRowContext(ctx, `UPDATE alert_rules SET name=$2,metric=$3,operator=$4,threshold=$5,duration_seconds=$6,severity=$7,enabled=$8
		WHERE id=$1 RETURNING created_at`,
		r.ID, r.Name, r.Metric, r.Operator, r.Threshold, r.DurationSeconds, r.Severity, r.Enabled).Scan(&r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// GetAlertRule returns one rule.
func (s *Store) GetAlertRule(ctx context.Context, id string) (AlertRule, error) {
	var r AlertRule
	err := s.DB.QueryRowContext(ctx, `SELECT id,name,metric,operator,threshold,duration_seconds,severity,enabled,created_at FROM alert_rules WHERE id=$1`, id).
		Scan(&r.ID, &r.Name, &r.Metric, &r.Operator, &r.Threshold, &r.DurationSeconds, &r.Severity, &r.Enabled, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// DeleteAlertRule removes a rule.
func (s *Store) DeleteAlertRule(ctx context.Context, id string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `DELETE FROM alert_rules WHERE id=$1`, id))
}

// FailedJob is a recently failed backup job or restore test.
type FailedJob struct {
	ID, ServerID, Error string
	FinishedAt          time.Time
}

// RecentFailures returns backup jobs (kind "backup") or restore tests (kind
// "restore") that failed since the given instant.
func (s *Store) RecentFailures(ctx context.Context, kind string, since time.Time) ([]FailedJob, error) {
	table := "backup_jobs"
	if kind == "restore" {
		table = "restore_tests"
	}
	q := `SELECT id, server_id, error, COALESCE(finished_at, created_at) FROM ` + table + `
		WHERE status='failed' AND COALESCE(finished_at, created_at) >= $1 ORDER BY 4`
	if kind == "maintenance" {
		// One row per targeted server of each failed maintenance run.
		q = `SELECT r.id::text, sid::text, r.message, COALESCE(r.finished_at, r.started_at)
		FROM maintenance_runs r CROSS JOIN LATERAL unnest(r.server_ids) AS sid
		WHERE r.status='failed' AND COALESCE(r.finished_at, r.started_at) >= $1 ORDER BY 4`
	}
	rows, err := s.DB.QueryContext(ctx, q, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FailedJob{}
	for rows.Next() {
		var f FailedJob
		if err := rows.Scan(&f.ID, &f.ServerID, &f.Error, &f.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AssignAlert sets (or clears with "") the owner of an unresolved alert.
func (s *Store) AssignAlert(ctx context.Context, alertID, assignee string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE alerts SET assigned_to=$2,
		assigned_at=CASE WHEN $2='' THEN NULL ELSE now() END WHERE id=$1 AND status<>'resolved'`, alertID, assignee))
}

// EscalateStaleAlerts bumps the escalation level of active (unacknowledged)
// alerts whose last escalation (or creation) is older than after, up to
// maxLevel. Warnings/info escalate to critical on the first bump. Returns the
// escalated alerts.
func (s *Store) EscalateStaleAlerts(ctx context.Context, after time.Duration, maxLevel int) ([]Alert, error) {
	rows, err := s.DB.QueryContext(ctx, `UPDATE alerts a SET escalation_level=a.escalation_level+1, escalated_at=now(),
		severity=CASE WHEN a.escalation_level+1>=1 THEN 'critical' ELSE a.severity END
		FROM (SELECT id FROM alerts WHERE status='active' AND escalation_level<$2
			AND COALESCE(escalated_at, created_at) <= now() - make_interval(secs => $1)) x
		WHERE a.id=x.id RETURNING a.id, a.server_id, a.title, a.message, a.severity, a.metric, a.escalation_level, a.assigned_to`,
		after.Seconds(), maxLevel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		var sid sql.NullString
		if err := rows.Scan(&a.ID, &sid, &a.Title, &a.Message, &a.Severity, &a.Metric, &a.EscalationLevel, &a.AssignedTo); err != nil {
			return nil, err
		}
		if sid.Valid {
			a.ServerID = &sid.String
		}
		a.Status = "active"
		out = append(out, a)
	}
	return out, rows.Err()
}

// LatestFailedServices returns the failed systemd units from the newest
// successful service.list operation of a server (nil if none recorded).
func (s *Store) LatestFailedServices(ctx context.Context, serverID string) ([]string, bool, error) {
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT result FROM operation_jobs WHERE server_id=$1 AND type='service.list'
		AND status='succeeded' AND result IS NOT NULL AND created_at > now() - interval '1 day' ORDER BY created_at DESC LIMIT 1`, serverID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var res struct {
		Services []struct {
			Unit   string `json:"unit"`
			Active string `json:"active"`
		} `json:"services"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return nil, false, nil
	}
	out := []string{}
	for _, sv := range res.Services {
		if sv.Active == "failed" {
			out = append(out, sv.Unit)
		}
	}
	return out, true, nil
}
