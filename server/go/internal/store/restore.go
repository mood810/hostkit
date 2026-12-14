package store

// Phase 8: restore jobs and automated restore tests.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ---------------------------------------------------------------- restore jobs

type RestoreJob struct {
	ID              string          `json:"id"`
	RecoveryPointID string          `json:"recovery_point_id"`
	SourceServerID  string          `json:"source_server_id"`
	TargetServerID  string          `json:"target_server_id"`
	DestinationID   string          `json:"destination_id"`
	SnapshotID      string          `json:"snapshot_id"`
	Kind            string          `json:"kind"`
	Mode            string          `json:"mode"`
	TargetPath      string          `json:"target_path"`
	Paths           []string        `json:"paths"`
	Targets         []string        `json:"targets"`
	TargetDatabase  string          `json:"target_database"`
	Overwrite       bool            `json:"overwrite"`
	OperationID     *string         `json:"operation_id,omitempty"`
	Status          string          `json:"status"`
	Progress        int             `json:"progress"`
	Message         string          `json:"message"`
	Error           string          `json:"error"`
	Output          string          `json:"output"`
	FilesRestored   int64           `json:"files_restored"`
	BytesRestored   int64           `json:"bytes_restored"`
	Preflight       json.RawMessage `json:"preflight"`
	RequestedBy     string          `json:"requested_by"`
	ConfirmedBy     string          `json:"confirmed_by"`
	RecoveryRunID   *string         `json:"recovery_run_id,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
}

// RestoreKinds are the accepted restore kinds.
var RestoreKinds = map[string]bool{"full": true, "directory": true, "file": true, "postgres": true, "mysql": true, "docker_volume": true, "config": true}

const restoreCols = `id,recovery_point_id,source_server_id,target_server_id,destination_id,snapshot_id,kind,mode,target_path,
array_to_json(paths)::text,array_to_json(targets)::text,target_database,overwrite,operation_id,status,progress,message,error,output,
files_restored,bytes_restored,preflight::text,requested_by,confirmed_by,recovery_run_id,created_at,started_at,finished_at`

func scanRestore(r scanner) (RestoreJob, error) {
	var j RestoreJob
	var paths, targets, pre string
	err := r.Scan(&j.ID, &j.RecoveryPointID, &j.SourceServerID, &j.TargetServerID, &j.DestinationID, &j.SnapshotID, &j.Kind, &j.Mode,
		&j.TargetPath, &paths, &targets, &j.TargetDatabase, &j.Overwrite, &j.OperationID, &j.Status, &j.Progress, &j.Message, &j.Error,
		&j.Output, &j.FilesRestored, &j.BytesRestored, &pre, &j.RequestedBy, &j.ConfirmedBy, &j.RecoveryRunID, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	j.Paths, j.Targets = jsonStrings(paths), jsonStrings(targets)
	if pre == "" {
		pre = "{}"
	}
	j.Preflight = json.RawMessage(pre)
	return j, err
}

func nullable(s *string) any {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}

// CreateRestoreJob inserts a queued restore job; r.ID is assigned.
func (s *Store) CreateRestoreJob(ctx context.Context, r *RestoreJob) error {
	r.ID = uuid.NewString()
	if len(r.Preflight) == 0 {
		r.Preflight = json.RawMessage(`{}`)
	}
	if r.Status == "" {
		r.Status = "queued"
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO restore_jobs (id,recovery_point_id,source_server_id,target_server_id,destination_id,snapshot_id,
kind,mode,target_path,paths,targets,target_database,overwrite,status,preflight,requested_by,confirmed_by,recovery_run_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16,$17,$18)`,
		r.ID, r.RecoveryPointID, r.SourceServerID, r.TargetServerID, r.DestinationID, r.SnapshotID, r.Kind, r.Mode, r.TargetPath,
		pgTextArray(r.Paths), pgTextArray(r.Targets), r.TargetDatabase, r.Overwrite, r.Status, string(r.Preflight), r.RequestedBy,
		r.ConfirmedBy, nullable(r.RecoveryRunID))
	if err != nil {
		return err
	}
	cur, err := s.GetRestoreJob(ctx, r.ID)
	if err == nil {
		*r = *cur
	}
	return err
}

func (s *Store) GetRestoreJob(ctx context.Context, id string) (*RestoreJob, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	j, err := scanRestore(s.DB.QueryRowContext(ctx, `SELECT `+restoreCols+` FROM restore_jobs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// ListRestoreJobs lists jobs where the server is source or target (all when empty).
func (s *Store) ListRestoreJobs(ctx context.Context, serverID string, limit int) ([]RestoreJob, error) {
	return s.ListRestoreJobsFiltered(ctx, serverID, "", limit)
}

// ListRestoreJobsFiltered additionally filters by status.
func (s *Store) ListRestoreJobsFiltered(ctx context.Context, serverID, status string, limit int) ([]RestoreJob, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+restoreCols+` FROM restore_jobs
WHERE ($1='' OR source_server_id::text=$1 OR target_server_id::text=$1) AND ($2='' OR status=$2) ORDER BY created_at DESC LIMIT $3`, serverID, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RestoreJob{}
	for rows.Next() {
		j, err := scanRestore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ActiveRestoreJobs returns queued and running jobs, oldest first.
func (s *Store) ActiveRestoreJobs(ctx context.Context) ([]RestoreJob, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+restoreCols+` FROM restore_jobs WHERE status IN ('queued','running') ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RestoreJob{}
	for rows.Next() {
		j, err := scanRestore(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// StartRestoreJob moves a queued job to running with its operation.
func (s *Store) StartRestoreJob(ctx context.Context, id, opID string) (bool, error) {
	return affected(s.DB.ExecContext(ctx, `UPDATE restore_jobs SET status='running',operation_id=$2,started_at=now(),message='dispatched to agent'
WHERE id=$1 AND status='queued'`, id, opID))
}

// SetRestorePreflight stores the preflight report.
func (s *Store) SetRestorePreflight(ctx context.Context, id string, pre json.RawMessage) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE restore_jobs SET preflight=$2::jsonb WHERE id=$1`, id, string(pre))
	return err
}

// UpdateRestoreJob records progress or a terminal outcome. Terminal jobs
// (succeeded, failed, cancelled) are never changed again.
func (s *Store) UpdateRestoreJob(ctx context.Context, id string, status, message, errStr, output string, progress int, files, bytes int64) error {
	terminal := status == "succeeded" || status == "failed" || status == "cancelled"
	_, err := s.DB.ExecContext(ctx, `UPDATE restore_jobs SET status=$2,message=$3,error=$4,output=CASE WHEN $5='' THEN output ELSE $5 END,
progress=$6,files_restored=GREATEST(files_restored,$7),bytes_restored=GREATEST(bytes_restored,$8),
finished_at=CASE WHEN $9 THEN now() ELSE finished_at END WHERE id=$1 AND status IN ('queued','running')`,
		id, status, truncate(message, 2000), truncate(errStr, 4000), truncate(output, 64<<10), progress, files, bytes, terminal)
	return err
}

// CancelRestoreJob cancels a queued or running job.
func (s *Store) CancelRestoreJob(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ok, err := affected(s.DB.ExecContext(ctx, `UPDATE restore_jobs SET status='cancelled',message='cancelled',finished_at=now()
WHERE id=$1 AND status IN ('queued','running')`, id))
	if err != nil {
		return err
	}
	if !ok {
		if _, gerr := s.GetRestoreJob(ctx, id); gerr != nil {
			return ErrNotFound
		}
		return ErrConflict
	}
	return nil
}

// ---------------------------------------------------------------- restore tests

type RestoreTest struct {
	ID               string          `json:"id"`
	RecoveryPointID  string          `json:"recovery_point_id"`
	PolicyID         *string         `json:"policy_id,omitempty"`
	ServerID         string          `json:"server_id"`
	DestinationID    string          `json:"destination_id"`
	SnapshotID       string          `json:"snapshot_id"`
	Kind             string          `json:"kind"`
	Trigger          string          `json:"trigger"`
	Status           string          `json:"status"`
	OperationID      *string         `json:"operation_id,omitempty"`
	IntegrityOK      bool            `json:"integrity_ok"`
	FilesVerified    int64           `json:"files_verified"`
	BytesVerified    int64           `json:"bytes_verified"`
	DBConsistent     *bool           `json:"db_consistent,omitempty"`
	DurationSeconds  int             `json:"duration_seconds"`
	BackupAgeSeconds int64           `json:"backup_age_seconds"`
	Details          json.RawMessage `json:"details"`
	Error            string          `json:"error"`
	RequestedBy      string          `json:"requested_by"`
	RecoveryRunID    *string         `json:"recovery_run_id,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	StartedAt        *time.Time      `json:"started_at,omitempty"`
	FinishedAt       *time.Time      `json:"finished_at,omitempty"`
}

const testCols = `id,recovery_point_id,policy_id,server_id,destination_id,snapshot_id,kind,trigger,status,operation_id,integrity_ok,
files_verified,bytes_verified,db_consistent,duration_seconds,backup_age_seconds,details::text,error,requested_by,recovery_run_id,created_at,started_at,finished_at`

func scanTest(r scanner) (RestoreTest, error) {
	var t RestoreTest
	var det string
	err := r.Scan(&t.ID, &t.RecoveryPointID, &t.PolicyID, &t.ServerID, &t.DestinationID, &t.SnapshotID, &t.Kind, &t.Trigger, &t.Status,
		&t.OperationID, &t.IntegrityOK, &t.FilesVerified, &t.BytesVerified, &t.DBConsistent, &t.DurationSeconds, &t.BackupAgeSeconds,
		&det, &t.Error, &t.RequestedBy, &t.RecoveryRunID, &t.CreatedAt, &t.StartedAt, &t.FinishedAt)
	if det == "" {
		det = "{}"
	}
	t.Details = json.RawMessage(det)
	return t, err
}

func (s *Store) CreateRestoreTest(ctx context.Context, t *RestoreTest) error {
	t.ID = uuid.NewString()
	if len(t.Details) == 0 {
		t.Details = json.RawMessage(`{}`)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO restore_tests (id,recovery_point_id,policy_id,server_id,destination_id,snapshot_id,kind,trigger,
backup_age_seconds,details,requested_by,recovery_run_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12)`,
		t.ID, t.RecoveryPointID, nullable(t.PolicyID), t.ServerID, t.DestinationID, t.SnapshotID, t.Kind, t.Trigger, t.BackupAgeSeconds,
		string(t.Details), t.RequestedBy, nullable(t.RecoveryRunID))
	if err != nil {
		return err
	}
	cur, err := s.GetRestoreTest(ctx, t.ID)
	if err == nil {
		*t = *cur
	}
	return err
}

func (s *Store) GetRestoreTest(ctx context.Context, id string) (*RestoreTest, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	t, err := scanTest(s.DB.QueryRowContext(ctx, `SELECT `+testCols+` FROM restore_tests WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) listTests(ctx context.Context, q string, args ...any) ([]RestoreTest, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+testCols+` FROM restore_tests WHERE `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RestoreTest{}
	for rows.Next() {
		t, err := scanTest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) ListRestoreTests(ctx context.Context, serverID string, limit int) ([]RestoreTest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.listTests(ctx, `($1='' OR server_id::text=$1) ORDER BY created_at DESC LIMIT $2`, serverID, limit)
}

// ActiveRestoreTests returns queued and running tests.
func (s *Store) ActiveRestoreTests(ctx context.Context) ([]RestoreTest, error) {
	return s.listTests(ctx, `status IN ('queued','running') ORDER BY created_at`)
}

// StartRestoreTest moves a queued test to running with its operation.
func (s *Store) StartRestoreTest(ctx context.Context, id, opID string) (bool, error) {
	return affected(s.DB.ExecContext(ctx, `UPDATE restore_tests SET status='running',operation_id=$2,started_at=now() WHERE id=$1 AND status='queued'`, id, opID))
}

// UpdateRestoreTest records the outcome of a test. A passed test marks its
// recovery point as restore_tested.
func (s *Store) UpdateRestoreTest(ctx context.Context, id string, status string, integrityOK bool, files, bytes int64, dbConsistent *bool, durationSec int, details json.RawMessage, errStr string) error {
	if len(details) == 0 {
		details = json.RawMessage(`{}`)
	}
	terminal := status == "passed" || status == "failed" || status == "cancelled"
	var rpID string
	err := s.DB.QueryRowContext(ctx, `UPDATE restore_tests SET status=$2,integrity_ok=$3,files_verified=$4,bytes_verified=$5,db_consistent=$6,
duration_seconds=$7,details=$8::jsonb,error=$9,finished_at=CASE WHEN $10 THEN now() ELSE finished_at END
WHERE id=$1 AND status IN ('queued','running') RETURNING recovery_point_id::text`,
		id, status, integrityOK, files, bytes, dbConsistent, durationSec, string(details), truncate(errStr, 4000), terminal).Scan(&rpID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == "passed" {
		_, err = s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET verification='restore_tested',verified_at=now() WHERE id=$1 AND status<>'pruned'`, rpID)
	}
	return err
}

// PolicyNeedsRestoreTest reports the newest available recovery point of the
// policy on the server when no restore test has run within intervalDays.
func (s *Store) PolicyNeedsRestoreTest(ctx context.Context, policyID string, intervalDays int) ([]RecoveryPoint, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT ON (server_id) `+rpCols+` FROM backup_recovery_points rp
WHERE policy_id=$1 AND status='available'
  AND NOT EXISTS (SELECT 1 FROM restore_tests t WHERE t.policy_id=$1 AND t.server_id=rp.server_id
                  AND (t.status IN ('queued','running') OR t.created_at > now() - make_interval(days => $2)))
ORDER BY server_id, created_at DESC`, policyID, intervalDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecoveryPoint{}
	for rows.Next() {
		p, err := scanRP(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
