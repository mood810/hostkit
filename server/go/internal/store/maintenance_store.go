package store

// Phase 6: server groups, maintenance windows, runs, steps and notifications.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// pgUUIDArray renders ids as a PostgreSQL array literal (ids are validated UUIDs).
func pgUUIDArray(ids []string) string { return "{" + strings.Join(ids, ",") + "}" }
func pgTextArray(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return "{" + strings.Join(q, ",") + "}"
}
func jsonStrings(s string) []string {
	var out []string
	_ = json.Unmarshal([]byte(s), &out)
	if out == nil {
		out = []string{}
	}
	return out
}

// ---------------------------------------------------------------- groups

type ServerGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	ServerIDs   []string  `json:"server_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const groupCols = `g.id,g.name,g.description,COALESCE((SELECT json_agg(m.server_id)::text FROM server_group_members m WHERE m.group_id=g.id),'[]'),g.created_at,g.updated_at`

func scanGroup(r scanner) (ServerGroup, error) {
	var g ServerGroup
	var ids string
	err := r.Scan(&g.ID, &g.Name, &g.Description, &ids, &g.CreatedAt, &g.UpdatedAt)
	g.ServerIDs = jsonStrings(ids)
	return g, err
}

func (s *Store) ListGroups(ctx context.Context) ([]ServerGroup, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+groupCols+` FROM server_groups g ORDER BY LOWER(g.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServerGroup{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetGroup(ctx context.Context, id string) (ServerGroup, error) {
	g, err := scanGroup(s.DB.QueryRowContext(ctx, `SELECT `+groupCols+` FROM server_groups g WHERE g.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrNotFound
	}
	return g, err
}

// SaveGroup creates (empty id) or updates a group and replaces its members.
func (s *Store) SaveGroup(ctx context.Context, g ServerGroup) (ServerGroup, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return g, err
	}
	defer tx.Rollback()
	if g.ID == "" {
		g.ID = uuid.NewString()
		_, err = tx.ExecContext(ctx, `INSERT INTO server_groups(id,name,description) VALUES($1,$2,$3)`, g.ID, g.Name, g.Description)
	} else {
		var r sql.Result
		r, err = tx.ExecContext(ctx, `UPDATE server_groups SET name=$2,description=$3,updated_at=now() WHERE id=$1`, g.ID, g.Name, g.Description)
		if err == nil {
			if n, _ := r.RowsAffected(); n == 0 {
				return g, ErrNotFound
			}
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "server_groups_name_idx") {
			return g, ErrConflict
		}
		return g, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_group_members WHERE group_id=$1`, g.ID); err != nil {
		return g, err
	}
	if len(g.ServerIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_group_members(group_id,server_id) SELECT $1, s.id FROM servers s WHERE s.id = ANY($2::uuid[]) ON CONFLICT DO NOTHING`, g.ID, pgUUIDArray(g.ServerIDs)); err != nil {
			return g, err
		}
	}
	if err := tx.Commit(); err != nil {
		return g, err
	}
	return s.GetGroup(ctx, g.ID)
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	r, err := s.DB.ExecContext(ctx, `DELETE FROM server_groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- windows

type MaintenanceWindow struct {
	ID                  string          `json:"id"`
	Title               string          `json:"title"`
	Description         string          `json:"description"`
	Procedure           string          `json:"procedure"`
	Timezone            string          `json:"timezone"`
	StartsAt            time.Time       `json:"starts_at"`
	EndsAt              time.Time       `json:"ends_at"`
	Recurrence          string          `json:"recurrence"`
	RecurrenceUntil     *time.Time      `json:"recurrence_until,omitempty"`
	ServerIDs           []string        `json:"server_ids"`
	GroupIDs            []string        `json:"group_ids"`
	Responsible         []string        `json:"responsible"`
	Steps               json.RawMessage `json:"steps"`
	SuppressAlerts      bool            `json:"suppress_alerts"`
	NotifyBeforeMinutes int             `json:"notify_before_minutes"`
	Status              string          `json:"status"`
	CreatedBy           string          `json:"created_by"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

const windowCols = `id,title,description,procedure,timezone,starts_at,ends_at,recurrence,recurrence_until,
 array_to_json(server_ids)::text,array_to_json(group_ids)::text,array_to_json(responsible)::text,steps::text,
 suppress_alerts,notify_before_minutes,status,created_by,created_at,updated_at`

func scanWindow(r scanner) (MaintenanceWindow, error) {
	var w MaintenanceWindow
	var sids, gids, resp, steps string
	err := r.Scan(&w.ID, &w.Title, &w.Description, &w.Procedure, &w.Timezone, &w.StartsAt, &w.EndsAt, &w.Recurrence, &w.RecurrenceUntil,
		&sids, &gids, &resp, &steps, &w.SuppressAlerts, &w.NotifyBeforeMinutes, &w.Status, &w.CreatedBy, &w.CreatedAt, &w.UpdatedAt)
	w.ServerIDs, w.GroupIDs, w.Responsible, w.Steps = jsonStrings(sids), jsonStrings(gids), jsonStrings(resp), json.RawMessage(steps)
	return w, err
}

func (s *Store) ListWindows(ctx context.Context, status string) ([]MaintenanceWindow, error) {
	q := `SELECT ` + windowCols + ` FROM maintenance_windows`
	args := []any{}
	if status != "" {
		q += ` WHERE status=$1`
		args = append(args, status)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY starts_at DESC LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceWindow{}
	for rows.Next() {
		w, err := scanWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) GetWindow(ctx context.Context, id string) (MaintenanceWindow, error) {
	w, err := scanWindow(s.DB.QueryRowContext(ctx, `SELECT `+windowCols+` FROM maintenance_windows WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// SaveWindow creates (empty id) or updates a window.
func (s *Store) SaveWindow(ctx context.Context, w MaintenanceWindow) (MaintenanceWindow, error) {
	args := []any{w.Title, w.Description, w.Procedure, w.Timezone, w.StartsAt, w.EndsAt, w.Recurrence, w.RecurrenceUntil,
		pgUUIDArray(w.ServerIDs), pgUUIDArray(w.GroupIDs), pgTextArray(w.Responsible), string(w.Steps), w.SuppressAlerts, w.NotifyBeforeMinutes}
	if w.ID == "" {
		w.ID = uuid.NewString()
		_, err := s.DB.ExecContext(ctx, `INSERT INTO maintenance_windows(title,description,procedure,timezone,starts_at,ends_at,recurrence,recurrence_until,
 server_ids,group_ids,responsible,steps,suppress_alerts,notify_before_minutes,id,created_by)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::uuid[],$10::uuid[],$11::text[],$12::jsonb,$13,$14,$15,$16)`, append(args, w.ID, w.CreatedBy)...)
		if err != nil {
			return w, err
		}
	} else {
		r, err := s.DB.ExecContext(ctx, `UPDATE maintenance_windows SET title=$1,description=$2,procedure=$3,timezone=$4,starts_at=$5,ends_at=$6,
 recurrence=$7,recurrence_until=$8,server_ids=$9::uuid[],group_ids=$10::uuid[],responsible=$11::text[],steps=$12::jsonb,
 suppress_alerts=$13,notify_before_minutes=$14,updated_at=now() WHERE id=$15`, append(args, w.ID)...)
		if err != nil {
			return w, err
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return w, ErrNotFound
		}
	}
	return s.GetWindow(ctx, w.ID)
}

func (s *Store) SetWindowStatus(ctx context.Context, id, status string) error {
	r, err := s.DB.ExecContext(ctx, `UPDATE maintenance_windows SET status=$2,updated_at=now() WHERE id=$1`, id, status)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWindow(ctx context.Context, id string) error {
	r, err := s.DB.ExecContext(ctx, `DELETE FROM maintenance_windows WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveTargets returns existing server ids from explicit ids and groups.
func (s *Store) ResolveTargets(ctx context.Context, serverIDs, groupIDs []string) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id::text FROM servers WHERE id = ANY($1::uuid[])
 UNION SELECT server_id::text FROM server_group_members WHERE group_id = ANY($2::uuid[]) ORDER BY 1`,
		pgUUIDArray(serverIDs), pgUUIDArray(groupIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- runs

type MaintenanceRun struct {
	ID              string     `json:"id"`
	WindowID        string     `json:"window_id"`
	WindowTitle     string     `json:"window_title"`
	OccurrenceStart time.Time  `json:"occurrence_start"`
	OccurrenceEnd   time.Time  `json:"occurrence_end"`
	Status          string     `json:"status"`
	ServerIDs       []string   `json:"server_ids"`
	SuppressAlerts  bool       `json:"suppress_alerts"`
	Message         string     `json:"message"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

type RunStep struct {
	ID            string          `json:"id"`
	RunID         string          `json:"run_id"`
	ServerID      string          `json:"server_id"`
	StepIndex     int             `json:"step_index"`
	Kind          string          `json:"kind"`
	Label         string          `json:"label"`
	OperationType string          `json:"operation_type"`
	Params        json.RawMessage `json:"params"`
	OperationID   *string         `json:"operation_id,omitempty"`
	Status        string          `json:"status"`
	Message       string          `json:"message"`
	StartedAt     *time.Time      `json:"started_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
}

const runCols = `r.id,r.window_id,w.title,r.occurrence_start,r.occurrence_end,r.status,array_to_json(r.server_ids)::text,r.suppress_alerts,r.message,r.started_at,r.finished_at`
const runFrom = ` FROM maintenance_runs r JOIN maintenance_windows w ON w.id=r.window_id`

func scanRun(r scanner) (MaintenanceRun, error) {
	var x MaintenanceRun
	var ids string
	err := r.Scan(&x.ID, &x.WindowID, &x.WindowTitle, &x.OccurrenceStart, &x.OccurrenceEnd, &x.Status, &ids, &x.SuppressAlerts, &x.Message, &x.StartedAt, &x.FinishedAt)
	x.ServerIDs = jsonStrings(ids)
	return x, err
}

const stepCols = `id,run_id,server_id,step_index,kind,label,operation_type,params::text,operation_id::text,status,message,started_at,finished_at`

func scanStep(r scanner) (RunStep, error) {
	var x RunStep
	var p string
	err := r.Scan(&x.ID, &x.RunID, &x.ServerID, &x.StepIndex, &x.Kind, &x.Label, &x.OperationType, &p, &x.OperationID, &x.Status, &x.Message, &x.StartedAt, &x.FinishedAt)
	x.Params = json.RawMessage(p)
	return x, err
}

// RunFilter narrows ListRuns.
type RunFilter struct {
	WindowID, ServerID, Status string
	Limit                      int
}

func (s *Store) ListRuns(ctx context.Context, f RunFilter) ([]MaintenanceRun, error) {
	q, args := `SELECT `+runCols+runFrom+` WHERE true`, []any{}
	add := func(cond string, v any) { args = append(args, v); q += strings.Replace(cond, "?", "$"+itoa(len(args)), 1) }
	if f.WindowID != "" {
		add(` AND r.window_id=?`, f.WindowID)
	}
	if f.ServerID != "" {
		add(` AND ?::uuid = ANY(r.server_ids)`, f.ServerID)
	}
	if f.Status != "" {
		add(` AND r.status=?`, f.Status)
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	add(` ORDER BY r.occurrence_start DESC LIMIT ?`, f.Limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceRun{}
	for rows.Next() {
		x, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func (s *Store) GetRun(ctx context.Context, id string) (MaintenanceRun, error) {
	x, err := scanRun(s.DB.QueryRowContext(ctx, `SELECT `+runCols+runFrom+` WHERE r.id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return x, ErrNotFound
	}
	return x, err
}

func (s *Store) RunSteps(ctx context.Context, runID string) ([]RunStep, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+stepCols+` FROM maintenance_run_steps WHERE run_id=$1 ORDER BY server_id, step_index`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunStep{}
	for rows.Next() {
		x, err := scanStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// NewRunStep is one planned action for one server.
type NewRunStep struct {
	ServerID, Kind, Label, OperationType string
	Params                               json.RawMessage
}

// StartRun inserts a run with its steps; created=false when the occurrence already has a run.
func (s *Store) StartRun(ctx context.Context, w MaintenanceWindow, occStart, occEnd time.Time, servers []string, steps []NewRunStep) (string, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	id := uuid.NewString()
	r, err := tx.ExecContext(ctx, `INSERT INTO maintenance_runs(id,window_id,occurrence_start,occurrence_end,server_ids,suppress_alerts)
 VALUES($1,$2,$3,$4,$5::uuid[],$6) ON CONFLICT (window_id,occurrence_start) DO NOTHING`, id, w.ID, occStart, occEnd, pgUUIDArray(servers), w.SuppressAlerts)
	if err != nil {
		return "", false, err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return "", false, nil
	}
	idx := map[string]int{}
	for _, st := range steps {
		params := string(st.Params)
		if strings.TrimSpace(params) == "" || params == "null" {
			params = "{}"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO maintenance_run_steps(id,run_id,server_id,step_index,kind,label,operation_type,params) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)`,
			uuid.NewString(), id, st.ServerID, idx[st.ServerID], st.Kind, st.Label, st.OperationType, params); err != nil {
			return "", false, err
		}
		idx[st.ServerID]++
	}
	if err := auditExec(ctx, tx, "maintenance", "maintenance.run.started", "", map[string]any{"run_id": id, "window_id": w.ID, "servers": len(servers)}); err != nil {
		return "", false, err
	}
	return id, true, tx.Commit()
}

// UpdateStep sets status, message and optionally the operation id.
func (s *Store) UpdateStep(ctx context.Context, id, status, message string, opID *string, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE maintenance_run_steps SET status=$2, message=$3, operation_id=COALESCE($4::uuid,operation_id),
 started_at=CASE WHEN started_at IS NULL AND $2<>'pending' AND $2<>'skipped' THEN $5 ELSE started_at END,
 finished_at=CASE WHEN $2 IN ('succeeded','failed','skipped') THEN $5 ELSE finished_at END WHERE id=$1`, id, status, message, opID, now)
	return err
}

// FinishRun sets the terminal status of a run.
func (s *Store) FinishRun(ctx context.Context, id, status, message string, now time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE maintenance_runs SET status=$2,message=$3,finished_at=$4 WHERE id=$1 AND status='running'`, id, status, message, now)
	if err == nil {
		_ = auditExec(ctx, s.DB, "maintenance", "maintenance.run."+status, "", map[string]any{"run_id": id, "message": message})
	}
	return err
}

// SkipRemaining skips unfinished steps of a run (optionally only one server).
func (s *Store) SkipRemaining(ctx context.Context, runID, serverID, message string, now time.Time) error {
	q := `UPDATE maintenance_run_steps SET status='skipped',message=$2,finished_at=$3 WHERE run_id=$1 AND status IN ('pending','running','verifying')`
	args := []any{runID, message, now}
	if serverID != "" {
		q += ` AND server_id=$4`
		args = append(args, serverID)
	}
	_, err := s.DB.ExecContext(ctx, q, args...)
	return err
}

// ActiveMaintenance returns running runs that include the server.
func (s *Store) ActiveMaintenance(ctx context.Context, serverID string) ([]MaintenanceRun, error) {
	return s.ListRuns(ctx, RunFilter{ServerID: serverID, Status: "running", Limit: 10})
}

// ServersInMaintenance maps server id -> true for running runs that suppress alerts.
func (s *Store) ServersInMaintenance(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT unnest(server_ids)::text FROM maintenance_runs WHERE status='running' AND suppress_alerts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- notifications

type MaintenanceNotification struct {
	ID              string     `json:"id"`
	WindowID        string     `json:"window_id"`
	RunID           *string    `json:"run_id,omitempty"`
	OccurrenceStart *time.Time `json:"occurrence_start,omitempty"`
	Kind            string     `json:"kind"`
	Title           string     `json:"title"`
	Message         string     `json:"message"`
	Recipients      []string   `json:"recipients"`
	CreatedAt       time.Time  `json:"created_at"`
	ReadAt          *time.Time `json:"read_at,omitempty"`
}

// Notify inserts a notification; duplicates of once-only kinds are ignored.
func (s *Store) Notify(ctx context.Context, n MaintenanceNotification) error {
	var runID any
	if n.RunID != nil {
		runID = *n.RunID
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO maintenance_notifications(id,window_id,run_id,occurrence_start,kind,title,message,recipients)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8::text[]) ON CONFLICT DO NOTHING`,
		uuid.NewString(), n.WindowID, runID, n.OccurrenceStart, n.Kind, n.Title, n.Message, pgTextArray(n.Recipients))
	return err
}

func (s *Store) ListNotifications(ctx context.Context, unreadOnly bool, limit int) ([]MaintenanceNotification, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id,window_id,run_id::text,occurrence_start,kind,title,message,array_to_json(recipients)::text,created_at,read_at FROM maintenance_notifications`
	if unreadOnly {
		q += ` WHERE read_at IS NULL`
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MaintenanceNotification{}
	for rows.Next() {
		var n MaintenanceNotification
		var rec string
		if err := rows.Scan(&n.ID, &n.WindowID, &n.RunID, &n.OccurrenceStart, &n.Kind, &n.Title, &n.Message, &rec, &n.CreatedAt, &n.ReadAt); err != nil {
			return nil, err
		}
		n.Recipients = jsonStrings(rec)
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) MarkNotificationsRead(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		_, err := s.DB.ExecContext(ctx, `UPDATE maintenance_notifications SET read_at=now() WHERE read_at IS NULL`)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE maintenance_notifications SET read_at=now() WHERE id = ANY($1::uuid[]) AND read_at IS NULL`, pgUUIDArray(ids))
	return err
}
