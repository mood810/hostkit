package store

// Phase 8: disaster recovery plans, recovery runs (drills / incidents) and
// the DR hub aggregate.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

type RecoveryPlan struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Tier        string          `json:"tier"`
	ServerIDs   []string        `json:"server_ids"`
	GroupIDs    []string        `json:"group_ids"`
	RPOMinutes  int             `json:"rpo_minutes"`
	RTOMinutes  int             `json:"rto_minutes"`
	Priority    int             `json:"priority"`
	DependsOn   []string        `json:"depends_on"`
	Steps       json.RawMessage `json:"steps"`
	Contacts    json.RawMessage `json:"contacts"`
	Notes       string          `json:"notes"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// PlanStep is one ordered step of a recovery plan.
type PlanStep struct {
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	ServerID string `json:"server_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// RunStep is a plan step with execution state inside a recovery run.
type RunStepState struct {
	PlanStep
	Done   bool       `json:"done"`
	DoneAt *time.Time `json:"done_at,omitempty"`
	DoneBy string     `json:"done_by,omitempty"`
	Note   string     `json:"note,omitempty"`
}

const planCols = `id,name,description,tier,array_to_json(server_ids)::text,array_to_json(group_ids)::text,rpo_minutes,rto_minutes,priority,
array_to_json(depends_on)::text,steps::text,contacts::text,notes,created_by,created_at,updated_at`

func scanPlan(r scanner) (RecoveryPlan, error) {
	var p RecoveryPlan
	var srv, grp, dep, steps, contacts string
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.Tier, &srv, &grp, &p.RPOMinutes, &p.RTOMinutes, &p.Priority, &dep, &steps, &contacts,
		&p.Notes, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	p.ServerIDs, p.GroupIDs, p.DependsOn = jsonStrings(srv), jsonStrings(grp), jsonStrings(dep)
	p.Steps, p.Contacts = rawOr(steps, "[]"), rawOr(contacts, "[]")
	return p, err
}

func rawOr(s, def string) json.RawMessage {
	if strings.TrimSpace(s) == "" {
		s = def
	}
	return json.RawMessage(s)
}

func planErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "recovery_plans_name_idx") {
		return ErrConflict
	}
	return err
}

func (s *Store) CreateRecoveryPlan(ctx context.Context, p *RecoveryPlan) error {
	p.ID = uuid.NewString()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO recovery_plans (id,name,description,tier,server_ids,group_ids,rpo_minutes,rto_minutes,priority,
depends_on,steps,contacts,notes,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14)`,
		p.ID, p.Name, p.Description, p.Tier, pgUUIDArray(p.ServerIDs), pgUUIDArray(p.GroupIDs), p.RPOMinutes, p.RTOMinutes, p.Priority,
		pgUUIDArray(p.DependsOn), string(rawOr(string(p.Steps), "[]")), string(rawOr(string(p.Contacts), "[]")), p.Notes, p.CreatedBy)
	if err != nil {
		return planErr(err)
	}
	cur, err := s.GetRecoveryPlan(ctx, p.ID)
	if err == nil {
		*p = *cur
	}
	return err
}

func (s *Store) GetRecoveryPlan(ctx context.Context, id string) (*RecoveryPlan, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	p, err := scanPlan(s.DB.QueryRowContext(ctx, `SELECT `+planCols+` FROM recovery_plans WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListRecoveryPlans returns plans in recovery order (priority, then name).
func (s *Store) ListRecoveryPlans(ctx context.Context) ([]RecoveryPlan, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+planCols+` FROM recovery_plans ORDER BY priority, LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecoveryPlan{}
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRecoveryPlan(ctx context.Context, id string, p *RecoveryPlan) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ok, err := affected(s.DB.ExecContext(ctx, `UPDATE recovery_plans SET name=$2,description=$3,tier=$4,server_ids=$5,group_ids=$6,rpo_minutes=$7,
rto_minutes=$8,priority=$9,depends_on=$10,steps=$11::jsonb,contacts=$12::jsonb,notes=$13,updated_at=now() WHERE id=$1`,
		id, p.Name, p.Description, p.Tier, pgUUIDArray(p.ServerIDs), pgUUIDArray(p.GroupIDs), p.RPOMinutes, p.RTOMinutes, p.Priority,
		pgUUIDArray(p.DependsOn), string(rawOr(string(p.Steps), "[]")), string(rawOr(string(p.Contacts), "[]")), p.Notes))
	if err != nil {
		return planErr(err)
	}
	if !ok {
		return ErrNotFound
	}
	cur, err := s.GetRecoveryPlan(ctx, id)
	if err == nil {
		*p = *cur
	}
	return err
}

func (s *Store) DeleteRecoveryPlan(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Drop the plan from other plans' dependencies.
	if _, err := tx.ExecContext(ctx, `UPDATE recovery_plans SET depends_on=array_remove(depends_on,$1::uuid) WHERE $1::uuid = ANY(depends_on)`, id); err != nil {
		return err
	}
	ok, err := affected(tx.ExecContext(ctx, `DELETE FROM recovery_plans WHERE id=$1`, id))
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	return tx.Commit()
}

// ---------------------------------------------------------------- runs

type RecoveryRun struct {
	ID              string          `json:"id"`
	PlanID          string          `json:"plan_id"`
	Kind            string          `json:"kind"`
	Status          string          `json:"status"`
	Steps           json.RawMessage `json:"steps"`
	RTOMinutes      int             `json:"rto_minutes"`
	RPOMinutes      int             `json:"rpo_minutes"`
	DataLossSeconds *int64          `json:"data_loss_seconds,omitempty"`
	Notes           string          `json:"notes"`
	StartedBy       string          `json:"started_by"`
	StartedAt       time.Time       `json:"started_at"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
	DurationSeconds *int            `json:"duration_seconds,omitempty"`
}

const recoveryRunCols = `id,plan_id,kind,status,steps::text,rto_minutes,rpo_minutes,data_loss_seconds,notes,started_by,started_at,finished_at,duration_seconds`

func scanRecoveryRun(r scanner) (RecoveryRun, error) {
	var x RecoveryRun
	var steps string
	err := r.Scan(&x.ID, &x.PlanID, &x.Kind, &x.Status, &steps, &x.RTOMinutes, &x.RPOMinutes, &x.DataLossSeconds, &x.Notes, &x.StartedBy,
		&x.StartedAt, &x.FinishedAt, &x.DurationSeconds)
	x.Steps = rawOr(steps, "[]")
	return x, err
}

// CreateRecoveryRun starts a run. When r.Steps is empty the plan's steps are
// copied; when DataLossSeconds is nil it is computed from the newest
// available recovery point of the plan's worst server.
func (s *Store) CreateRecoveryRun(ctx context.Context, r *RecoveryRun) error {
	p, err := s.GetRecoveryPlan(ctx, r.PlanID)
	if err != nil {
		return err
	}
	if len(r.Steps) == 0 || string(r.Steps) == "null" {
		var ps []PlanStep
		_ = json.Unmarshal(p.Steps, &ps)
		st := make([]RunStepState, 0, len(ps))
		for _, x := range ps {
			st = append(st, RunStepState{PlanStep: x})
		}
		r.Steps, _ = json.Marshal(st)
	}
	if r.RTOMinutes == 0 {
		r.RTOMinutes = p.RTOMinutes
	}
	if r.RPOMinutes == 0 {
		r.RPOMinutes = p.RPOMinutes
	}
	if r.DataLossSeconds == nil {
		if servers, err := s.ResolveTargets(ctx, p.ServerIDs, p.GroupIDs); err == nil && len(servers) > 0 {
			var worst sql.NullInt64
			// Servers without any recovery point count as unbounded loss (NULL is skipped by max; handled below).
			_ = s.DB.QueryRowContext(ctx, `SELECT max(age) FROM (
  SELECT EXTRACT(EPOCH FROM now() - max(rp.created_at))::bigint AS age FROM unnest($1::uuid[]) sid
  LEFT JOIN backup_recovery_points rp ON rp.server_id = sid AND rp.status='available' GROUP BY sid) x`, pgUUIDArray(servers)).Scan(&worst)
			if worst.Valid {
				v := worst.Int64
				r.DataLossSeconds = &v
			}
		}
	}
	r.ID = uuid.NewString()
	_, err = s.DB.ExecContext(ctx, `INSERT INTO recovery_runs (id,plan_id,kind,steps,rto_minutes,rpo_minutes,data_loss_seconds,notes,started_by)
VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9)`, r.ID, r.PlanID, r.Kind, string(r.Steps), r.RTOMinutes, r.RPOMinutes, r.DataLossSeconds, r.Notes, r.StartedBy)
	if err != nil {
		return err
	}
	cur, err := s.GetRecoveryRun(ctx, r.ID)
	if err == nil {
		*r = *cur
	}
	return err
}

func (s *Store) GetRecoveryRun(ctx context.Context, id string) (*RecoveryRun, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	x, err := scanRecoveryRun(s.DB.QueryRowContext(ctx, `SELECT `+recoveryRunCols+` FROM recovery_runs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &x, nil
}

// ListRecoveryRuns lists runs of one plan, or of all plans when planID is empty.
func (s *Store) ListRecoveryRuns(ctx context.Context, planID string, limit int) ([]RecoveryRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+recoveryRunCols+` FROM recovery_runs WHERE ($1='' OR plan_id::text=$1) ORDER BY started_at DESC LIMIT $2`, planID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecoveryRun{}
	for rows.Next() {
		x, err := scanRecoveryRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// UpdateRecoveryRunStep checks (or unchecks) one step of a running run.
func (s *Store) UpdateRecoveryRunStep(ctx context.Context, runID string, stepIndex int, done bool, note, doneBy string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var status, raw string
	err = tx.QueryRowContext(ctx, `SELECT status, steps::text FROM recovery_runs WHERE id=$1 FOR UPDATE`, runID).Scan(&status, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if status != "running" {
		return ErrConflict
	}
	var steps []RunStepState
	if err := json.Unmarshal([]byte(raw), &steps); err != nil {
		return err
	}
	if stepIndex < 0 || stepIndex >= len(steps) {
		return ErrNotFound
	}
	st := &steps[stepIndex]
	st.Done, st.Note = done, truncate(note, 2000)
	if done {
		now := time.Now().UTC()
		st.DoneAt, st.DoneBy = &now, doneBy
	} else {
		st.DoneAt, st.DoneBy = nil, ""
	}
	b, _ := json.Marshal(steps)
	if _, err := tx.ExecContext(ctx, `UPDATE recovery_runs SET steps=$2::jsonb WHERE id=$1`, runID, string(b)); err != nil {
		return err
	}
	return tx.Commit()
}

// FinishRecoveryRun ends a running run with passed, failed or aborted.
func (s *Store) FinishRecoveryRun(ctx context.Context, runID string, status string, notes string) error {
	if _, err := uuid.Parse(runID); err != nil {
		return ErrNotFound
	}
	ok, err := affected(s.DB.ExecContext(ctx, `UPDATE recovery_runs SET status=$2,notes=CASE WHEN $3='' THEN notes ELSE $3 END,finished_at=now(),
duration_seconds=EXTRACT(EPOCH FROM now()-started_at)::int WHERE id=$1 AND status='running'`, runID, status, truncate(notes, 8000)))
	if err != nil {
		return err
	}
	if !ok {
		if _, gerr := s.GetRecoveryRun(ctx, runID); gerr != nil {
			return ErrNotFound
		}
		return ErrConflict
	}
	return nil
}

// ---------------------------------------------------------------- hub

// ServerRPO is the recovery point objective status of one server.
type ServerRPO struct {
	ServerID       string     `json:"server_id"`
	Name           string     `json:"name"`
	Tier           string     `json:"tier"`
	RPOMinutes     int        `json:"rpo_minutes"`
	LastBackupAt   *time.Time `json:"last_backup_at,omitempty"`
	AgeSeconds     *int64     `json:"age_seconds,omitempty"`
	Compliant      bool       `json:"compliant"`
	Verification   string     `json:"verification"`
	LastRestoreAt  *time.Time `json:"last_restore_test_at,omitempty"`
	LastTestPassed *bool      `json:"last_restore_test_passed,omitempty"`
}

// GetDRHubStats aggregates the DR hub: server count, tier breakdown, RPO
// compliance (latest recovery point vs the strictest plan RPO covering the
// server, default 24 h), active drills and unverified recovery points.
func (s *Store) GetDRHubStats(ctx context.Context) (map[string]any, error) {
	plans, err := s.ListRecoveryPlans(ctx)
	if err != nil {
		return nil, err
	}
	tierRank := map[string]int{"tier1": 1, "tier2": 2, "tier3": 3}
	type obj struct {
		tier string
		rpo  int
	}
	objectives := map[string]obj{}
	for _, p := range plans {
		ids, err := s.ResolveTargets(ctx, p.ServerIDs, p.GroupIDs)
		if err != nil {
			continue
		}
		for _, id := range ids {
			cur, ok := objectives[id]
			if !ok {
				objectives[id] = obj{p.Tier, p.RPOMinutes}
				continue
			}
			if tierRank[p.Tier] < tierRank[cur.tier] {
				cur.tier = p.Tier
			}
			if p.RPOMinutes < cur.rpo {
				cur.rpo = p.RPOMinutes
			}
			objectives[id] = cur
		}
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT s.id::text, s.name,
  (SELECT max(created_at) FROM backup_recovery_points rp WHERE rp.server_id=s.id AND rp.status='available'),
  COALESCE((SELECT verification FROM backup_recovery_points rp WHERE rp.server_id=s.id AND rp.status='available' ORDER BY created_at DESC LIMIT 1),''),
  (SELECT max(finished_at) FROM restore_tests t WHERE t.server_id=s.id AND t.status IN ('passed','failed')),
  (SELECT t.status='passed' FROM restore_tests t WHERE t.server_id=s.id AND t.status IN ('passed','failed') ORDER BY finished_at DESC NULLS LAST LIMIT 1)
FROM servers s ORDER BY LOWER(s.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	servers := []ServerRPO{}
	tiers := map[string]int{"tier1": 0, "tier2": 0, "tier3": 0, "unassigned": 0}
	compliant := 0
	for rows.Next() {
		var x ServerRPO
		if err := rows.Scan(&x.ServerID, &x.Name, &x.LastBackupAt, &x.Verification, &x.LastRestoreAt, &x.LastTestPassed); err != nil {
			return nil, err
		}
		x.RPOMinutes = 1440
		x.Tier = "unassigned"
		if o, ok := objectives[x.ServerID]; ok {
			x.Tier, x.RPOMinutes = o.tier, o.rpo
		}
		tiers[x.Tier]++
		if x.LastBackupAt != nil {
			age := int64(now.Sub(*x.LastBackupAt).Seconds())
			x.AgeSeconds = &age
			x.Compliant = age <= int64(x.RPOMinutes)*60
		}
		if x.Compliant {
			compliant++
		}
		servers = append(servers, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var activeDrills, activeIncidents, unverified, tests30, passed30 int
	err = s.DB.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM recovery_runs WHERE status='running' AND kind='drill'),
 (SELECT count(*) FROM recovery_runs WHERE status='running' AND kind='incident'),
 (SELECT count(*) FROM backup_recovery_points WHERE status='available' AND verification NOT IN ('integrity_ok','restore_tested')),
 (SELECT count(*) FROM restore_tests WHERE status IN ('passed','failed') AND created_at > now()-interval '30 days'),
 (SELECT count(*) FROM restore_tests WHERE status='passed' AND created_at > now()-interval '30 days')`).Scan(
		&activeDrills, &activeIncidents, &unverified, &tests30, &passed30)
	if err != nil {
		return nil, err
	}
	pct := 0.0
	if len(servers) > 0 {
		pct = float64(compliant) * 100 / float64(len(servers))
	}
	return map[string]any{
		"server_count":         len(servers),
		"rpo_compliant":        compliant,
		"rpo_compliance_pct":   pct,
		"tiers":                tiers,
		"active_drills":        activeDrills,
		"active_incidents":     activeIncidents,
		"unverified_points":    unverified,
		"restore_tests_30d":    tests30,
		"restore_passed_30d":   passed30,
		"plans":                len(plans),
		"servers":              servers,
	}, nil
}
