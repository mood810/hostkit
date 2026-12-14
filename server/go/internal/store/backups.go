package store

// Phase 7: backup destinations, policies, jobs, recovery points and
// notifications. Secrets are stored only as sealed bytes; this package never
// decrypts them (sealing lives in the API with BACKUP_CREDENTIAL_KEY).

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ---------------------------------------------------------------- destinations

type BackupDestination struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Kind         string          `json:"kind"`
	Config       json.RawMessage `json:"config"`
	HasSecrets   bool            `json:"has_credentials"`
	IsDefault    bool            `json:"is_default"`
	ObjectLock   bool            `json:"object_lock"`
	Status       string          `json:"status"`
	LastTestedAt *time.Time      `json:"last_tested_at,omitempty"`
	LastError    string          `json:"last_error"`
	UsedBytes    int64           `json:"used_bytes"`
	CreatedBy    string          `json:"created_by"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	// Sealed material, never serialised.
	CredentialsSealed []byte `json:"-"`
	RepoPasswordSealed []byte `json:"-"`
}

const destCols = `id,name,kind,config::text,credentials_sealed,repo_password_sealed,is_default,object_lock,status,last_tested_at,last_error,used_bytes,created_by,created_at,updated_at`

func scanDest(r scanner) (BackupDestination, error) {
	var d BackupDestination
	var cfg string
	err := r.Scan(&d.ID, &d.Name, &d.Kind, &cfg, &d.CredentialsSealed, &d.RepoPasswordSealed, &d.IsDefault, &d.ObjectLock, &d.Status, &d.LastTestedAt, &d.LastError, &d.UsedBytes, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt)
	d.Config = json.RawMessage(cfg)
	d.HasSecrets = len(d.CredentialsSealed) > 0
	return d, err
}

func (s *Store) ListDestinations(ctx context.Context) ([]BackupDestination, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+destCols+` FROM backup_destinations ORDER BY is_default DESC, LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupDestination{}
	for rows.Next() {
		d, err := scanDest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDestination(ctx context.Context, id string) (BackupDestination, error) {
	if _, err := uuid.Parse(id); err != nil {
		return BackupDestination{}, ErrNotFound
	}
	d, err := scanDest(s.DB.QueryRowContext(ctx, `SELECT `+destCols+` FROM backup_destinations WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// SaveDestination inserts (empty ID) or updates a destination. A nil
// credentials slice on update keeps the stored credentials.
func (s *Store) SaveDestination(ctx context.Context, d BackupDestination) (BackupDestination, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	if d.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE backup_destinations SET is_default=false WHERE is_default AND id::text<>$1`, d.ID); err != nil {
			return d, err
		}
	}
	if d.ID == "" {
		d.ID = uuid.NewString()
		_, err = tx.ExecContext(ctx, `INSERT INTO backup_destinations (id,name,kind,config,credentials_sealed,repo_password_sealed,is_default,object_lock,created_by)
VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9)`, d.ID, d.Name, d.Kind, string(d.Config), d.CredentialsSealed, d.RepoPasswordSealed, d.IsDefault, d.ObjectLock, d.CreatedBy)
	} else {
		var res sql.Result
		res, err = tx.ExecContext(ctx, `UPDATE backup_destinations SET name=$2,config=$3::jsonb,credentials_sealed=COALESCE($4,credentials_sealed),
is_default=$5,object_lock=$6,status=CASE WHEN $4::bytea IS NULL THEN status ELSE 'untested' END,updated_at=now() WHERE id=$1`,
			d.ID, d.Name, string(d.Config), d.CredentialsSealed, d.IsDefault, d.ObjectLock)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				return d, ErrNotFound
			}
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "backup_destinations_name_idx") {
			return d, ErrConflict
		}
		return d, err
	}
	if err := tx.Commit(); err != nil {
		return d, err
	}
	return s.GetDestination(ctx, d.ID)
}

// DeleteDestination refuses while policies still reference it.
func (s *Store) DeleteDestination(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM backup_policies WHERE $1::uuid = ANY(destination_ids)`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrConflict
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM backup_destinations WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetDestinationStatus(ctx context.Context, id, status, lastErr string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_destinations SET status=$2,last_error=$3,last_tested_at=now(),updated_at=now() WHERE id=$1`, id, status, truncate(lastErr, 2000))
	return err
}

func (s *Store) RefreshDestinationUsage(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_destinations SET used_bytes=COALESCE((SELECT sum(added_bytes) FROM backup_recovery_points WHERE destination_id=$1 AND status<>'pruned'),0) WHERE id=$1`, id)
	return err
}

// ---------------------------------------------------------------- policies

type BackupPolicy struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	Kind              string     `json:"kind"`
	ServerIDs         []string   `json:"server_ids"`
	GroupIDs          []string   `json:"group_ids"`
	DestinationIDs    []string   `json:"destination_ids"`
	IncludePaths      []string   `json:"include_paths"`
	ExcludePaths      []string   `json:"exclude_paths"`
	Targets           []string   `json:"targets"`
	Schedule          string     `json:"schedule"`
	ScheduleTime      string     `json:"schedule_time"`
	Timezone          string     `json:"timezone"`
	WindowMinutes     int        `json:"window_minutes"`
	MaxConcurrent     int        `json:"max_concurrent"`
	MaxRetries        int        `json:"max_retries"`
	RetryDelayMinutes int        `json:"retry_delay_minutes"`
	BandwidthKbps     int        `json:"bandwidth_kbps"`
	Priority          int        `json:"priority"`
	KeepLast          int        `json:"keep_last"`
	KeepHourly        int        `json:"keep_hourly"`
	KeepDaily         int        `json:"keep_daily"`
	KeepWeekly        int        `json:"keep_weekly"`
	KeepMonthly       int        `json:"keep_monthly"`
	KeepYearly        int        `json:"keep_yearly"`
	VerifyAfter       bool       `json:"verify_after"`
	NotifyOnFailure   bool       `json:"notify_on_failure"`
	Enabled           bool       `json:"enabled"`
	LastScheduledAt   *time.Time `json:"last_scheduled_at,omitempty"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

const policyCols = `id,name,description,kind,array_to_json(server_ids)::text,array_to_json(group_ids)::text,array_to_json(destination_ids)::text,
array_to_json(include_paths)::text,array_to_json(exclude_paths)::text,array_to_json(targets)::text,schedule,schedule_time,timezone,window_minutes,
max_concurrent,max_retries,retry_delay_minutes,bandwidth_kbps,priority,keep_last,keep_hourly,keep_daily,keep_weekly,keep_monthly,keep_yearly,
verify_after,notify_on_failure,enabled,last_scheduled_at,created_by,created_at,updated_at`

func scanPolicy(r scanner) (BackupPolicy, error) {
	var p BackupPolicy
	var a [6]string
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.Kind, &a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &p.Schedule, &p.ScheduleTime, &p.Timezone,
		&p.WindowMinutes, &p.MaxConcurrent, &p.MaxRetries, &p.RetryDelayMinutes, &p.BandwidthKbps, &p.Priority, &p.KeepLast, &p.KeepHourly,
		&p.KeepDaily, &p.KeepWeekly, &p.KeepMonthly, &p.KeepYearly, &p.VerifyAfter, &p.NotifyOnFailure, &p.Enabled, &p.LastScheduledAt,
		&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	p.ServerIDs, p.GroupIDs, p.DestinationIDs = jsonStrings(a[0]), jsonStrings(a[1]), jsonStrings(a[2])
	p.IncludePaths, p.ExcludePaths, p.Targets = jsonStrings(a[3]), jsonStrings(a[4]), jsonStrings(a[5])
	return p, err
}

func (s *Store) ListPolicies(ctx context.Context) ([]BackupPolicy, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+policyCols+` FROM backup_policies ORDER BY LOWER(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupPolicy{}
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPolicy(ctx context.Context, id string) (BackupPolicy, error) {
	if _, err := uuid.Parse(id); err != nil {
		return BackupPolicy{}, ErrNotFound
	}
	p, err := scanPolicy(s.DB.QueryRowContext(ctx, `SELECT `+policyCols+` FROM backup_policies WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *Store) SavePolicy(ctx context.Context, p BackupPolicy) (BackupPolicy, error) {
	args := []any{p.Name, p.Description, p.Kind, pgUUIDArray(p.ServerIDs), pgUUIDArray(p.GroupIDs), pgUUIDArray(p.DestinationIDs),
		pgTextArray(p.IncludePaths), pgTextArray(p.ExcludePaths), pgTextArray(p.Targets), p.Schedule, p.ScheduleTime, p.Timezone,
		p.WindowMinutes, p.MaxConcurrent, p.MaxRetries, p.RetryDelayMinutes, p.BandwidthKbps, p.Priority, p.KeepLast, p.KeepHourly,
		p.KeepDaily, p.KeepWeekly, p.KeepMonthly, p.KeepYearly, p.VerifyAfter, p.NotifyOnFailure, p.Enabled}
	if p.ID == "" {
		p.ID = uuid.NewString()
		args = append([]any{p.ID}, append(args, p.CreatedBy)...)
		_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_policies (id,name,description,kind,server_ids,group_ids,destination_ids,include_paths,
exclude_paths,targets,schedule,schedule_time,timezone,window_minutes,max_concurrent,max_retries,retry_delay_minutes,bandwidth_kbps,priority,
keep_last,keep_hourly,keep_daily,keep_weekly,keep_monthly,keep_yearly,verify_after,notify_on_failure,enabled,created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29)`, args...)
		if err != nil {
			return p, err
		}
	} else {
		args = append([]any{p.ID}, args...)
		res, err := s.DB.ExecContext(ctx, `UPDATE backup_policies SET name=$2,description=$3,kind=$4,server_ids=$5,group_ids=$6,destination_ids=$7,
include_paths=$8,exclude_paths=$9,targets=$10,schedule=$11,schedule_time=$12,timezone=$13,window_minutes=$14,max_concurrent=$15,max_retries=$16,
retry_delay_minutes=$17,bandwidth_kbps=$18,priority=$19,keep_last=$20,keep_hourly=$21,keep_daily=$22,keep_weekly=$23,keep_monthly=$24,
keep_yearly=$25,verify_after=$26,notify_on_failure=$27,enabled=$28,updated_at=now() WHERE id=$1`, args...)
		if err != nil {
			return p, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return p, ErrNotFound
		}
	}
	return s.GetPolicy(ctx, p.ID)
}

func (s *Store) DeletePolicy(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM backup_policies WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) MarkPolicyScheduled(ctx context.Context, id string, at time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_policies SET last_scheduled_at=$2 WHERE id=$1`, id, at)
	return err
}

// ---------------------------------------------------------------- jobs

type BackupJob struct {
	ID                string          `json:"id"`
	PolicyID          *string         `json:"policy_id,omitempty"`
	ServerID          string          `json:"server_id"`
	DestinationID     string          `json:"destination_id"`
	Kind              string          `json:"kind"`
	Trigger           string          `json:"trigger"`
	Status            string          `json:"status"`
	Priority          int             `json:"priority"`
	Attempt           int             `json:"attempt"`
	RetryAfter        *time.Time      `json:"retry_after,omitempty"`
	OperationID       *string         `json:"operation_id,omitempty"`
	VerifyOperationID *string         `json:"verify_operation_id,omitempty"`
	Params            json.RawMessage `json:"params"`
	Progress          int             `json:"progress"`
	Message           string          `json:"message"`
	Error             string          `json:"error"`
	SnapshotID        string          `json:"snapshot_id"`
	FilesNew          int64           `json:"files_new"`
	FilesTotal        int64           `json:"files_total"`
	BytesAdded        int64           `json:"bytes_added"`
	BytesProcessed    int64           `json:"bytes_processed"`
	RequestedBy       string          `json:"requested_by"`
	CreatedAt         time.Time       `json:"created_at"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	FinishedAt        *time.Time      `json:"finished_at,omitempty"`
}

const jobCols = `id,policy_id,server_id,destination_id,kind,trigger,status,priority,attempt,retry_after,operation_id,verify_operation_id,params::text,
progress,message,error,snapshot_id,files_new,files_total,bytes_added,bytes_processed,requested_by,created_at,started_at,finished_at`

func scanJob(r scanner) (BackupJob, error) {
	var j BackupJob
	var params string
	err := r.Scan(&j.ID, &j.PolicyID, &j.ServerID, &j.DestinationID, &j.Kind, &j.Trigger, &j.Status, &j.Priority, &j.Attempt, &j.RetryAfter,
		&j.OperationID, &j.VerifyOperationID, &params, &j.Progress, &j.Message, &j.Error, &j.SnapshotID, &j.FilesNew, &j.FilesTotal,
		&j.BytesAdded, &j.BytesProcessed, &j.RequestedBy, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	j.Params = json.RawMessage(params)
	return j, err
}

type NewBackupJob struct {
	PolicyID, ServerID, DestinationID, Kind, Trigger, RequestedBy string
	Priority, Attempt                                             int
	RetryAfter                                                    *time.Time
	Params                                                        json.RawMessage
}

func (s *Store) CreateBackupJob(ctx context.Context, n NewBackupJob) (BackupJob, error) {
	id := uuid.NewString()
	if n.Attempt < 1 {
		n.Attempt = 1
	}
	if len(n.Params) == 0 {
		n.Params = json.RawMessage(`{}`)
	}
	var pol any
	if n.PolicyID != "" {
		pol = n.PolicyID
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_jobs (id,policy_id,server_id,destination_id,kind,trigger,priority,attempt,retry_after,params,requested_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11)`, id, pol, n.ServerID, n.DestinationID, n.Kind, n.Trigger, n.Priority, n.Attempt, n.RetryAfter, string(n.Params), n.RequestedBy)
	if err != nil {
		return BackupJob{}, err
	}
	return s.GetBackupJob(ctx, id)
}

func (s *Store) GetBackupJob(ctx context.Context, id string) (BackupJob, error) {
	if _, err := uuid.Parse(id); err != nil {
		return BackupJob{}, ErrNotFound
	}
	j, err := scanJob(s.DB.QueryRowContext(ctx, `SELECT `+jobCols+` FROM backup_jobs WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// BackupJobByOperation finds the job a backup operation belongs to.
func (s *Store) BackupJobByOperation(ctx context.Context, opID string) (BackupJob, error) {
	j, err := scanJob(s.DB.QueryRowContext(ctx, `SELECT `+jobCols+` FROM backup_jobs WHERE operation_id=$1 OR verify_operation_id=$1 LIMIT 1`, opID))
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

type JobFilter struct {
	ServerID, PolicyID, Status string
	Limit                      int
}

func (s *Store) ListBackupJobs(ctx context.Context, f JobFilter) ([]BackupJob, error) {
	q := `SELECT ` + jobCols + ` FROM backup_jobs WHERE ($1='' OR server_id::text=$1) AND ($2='' OR policy_id::text=$2) AND ($3='' OR status=$3)
ORDER BY created_at DESC LIMIT $4`
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, q, f.ServerID, f.PolicyID, f.Status, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupJob{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// DueBackupJobs returns queued jobs ready to dispatch, highest priority first.
func (s *Store) DueBackupJobs(ctx context.Context, now time.Time, limit int) ([]BackupJob, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+jobCols+` FROM backup_jobs WHERE status='queued' AND (retry_after IS NULL OR retry_after<=$1)
ORDER BY priority DESC, created_at LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupJob{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ActiveBackupJobs returns running or verifying jobs.
func (s *Store) ActiveBackupJobs(ctx context.Context) ([]BackupJob, error) {
	return s.listJobsWhere(ctx, `status IN ('running','verifying')`)
}

func (s *Store) listJobsWhere(ctx context.Context, where string, args ...any) ([]BackupJob, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+jobCols+` FROM backup_jobs WHERE `+where+` ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupJob{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// CountActiveForPolicy counts running/verifying jobs of a policy.
func (s *Store) CountActiveForPolicy(ctx context.Context, policyID string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM backup_jobs WHERE policy_id=$1 AND status IN ('running','verifying')`, policyID).Scan(&n)
	return n, err
}

// HasPendingJob reports whether a server/destination/policy already has unfinished work.
func (s *Store) HasPendingJob(ctx context.Context, policyID, serverID, destID string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM backup_jobs WHERE policy_id=$1 AND server_id=$2 AND destination_id=$3 AND status IN ('queued','running','verifying')`,
		policyID, serverID, destID).Scan(&n)
	return n > 0, err
}

// affected reports whether an UPDATE changed at least one row.
func affected(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// Job status transitions are compare-and-set: each only applies while the job
// is still in the state the caller observed, so a late engine update can never
// resurrect a cancelled job or move it on to verification.

// StartBackupJob moves a queued job to running. ok is false when the job is
// no longer queued (for example it was cancelled meanwhile).
func (s *Store) StartBackupJob(ctx context.Context, id, opID string) (bool, error) {
	return affected(s.DB.ExecContext(ctx, `UPDATE backup_jobs SET status='running',operation_id=$2,started_at=now(),message='dispatched to agent' WHERE id=$1 AND status='queued'`, id, opID))
}

// UpdateBackupJobProgress only touches running jobs.
func (s *Store) UpdateBackupJobProgress(ctx context.Context, id string, progress int, msg string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_jobs SET progress=$2,message=$3 WHERE id=$1 AND status='running'`, id, progress, truncate(msg, 2000))
	return err
}

type JobStats struct {
	SnapshotID                                  string
	FilesNew, FilesTotal, BytesAdded, BytesProc int64
}

// VerifyBackupJob moves a running job to verifying.
func (s *Store) VerifyBackupJob(ctx context.Context, id, verifyOpID string, st JobStats) (bool, error) {
	return affected(s.DB.ExecContext(ctx, `UPDATE backup_jobs SET status='verifying',verify_operation_id=$2,snapshot_id=$3,files_new=$4,files_total=$5,
bytes_added=$6,bytes_processed=$7,progress=90,message='verifying integrity' WHERE id=$1 AND status='running'`, id, verifyOpID, st.SnapshotID, st.FilesNew, st.FilesTotal, st.BytesAdded, st.BytesProc))
}

// FinishBackupJob moves a job from status `from` to a terminal status. ok is
// false when the job had already left `from` (cancelled, finished elsewhere).
func (s *Store) FinishBackupJob(ctx context.Context, id, from, status, msg, errText string, st *JobStats) (bool, error) {
	if st != nil {
		return affected(s.DB.ExecContext(ctx, `UPDATE backup_jobs SET status=$2,message=$3,error=$4,progress=100,finished_at=now(),snapshot_id=$5,files_new=$6,
files_total=$7,bytes_added=$8,bytes_processed=$9 WHERE id=$1 AND status=$10`, id, status, truncate(msg, 2000), truncate(errText, 4000), st.SnapshotID, st.FilesNew, st.FilesTotal, st.BytesAdded, st.BytesProc, from))
	}
	return affected(s.DB.ExecContext(ctx, `UPDATE backup_jobs SET status=$2,message=$3,error=$4,finished_at=now() WHERE id=$1 AND status=$5`, id, status, truncate(msg, 2000), truncate(errText, 4000), from))
}

// CancelBackupJob cancels a queued/running job and returns its operation ids.
func (s *Store) CancelBackupJob(ctx context.Context, id, by string) (BackupJob, error) {
	j, err := s.GetBackupJob(ctx, id)
	if err != nil {
		return j, err
	}
	if j.Status != "queued" && j.Status != "running" && j.Status != "verifying" {
		return j, ErrConflict
	}
	ok, err := affected(s.DB.ExecContext(ctx, `UPDATE backup_jobs SET status='cancelled',message=$2,finished_at=now() WHERE id=$1 AND status IN ('queued','running','verifying')`, id, "cancelled by "+by))
	if err == nil && !ok {
		return j, ErrConflict
	}
	return j, err
}

// ---------------------------------------------------------------- recovery points

type RecoveryPoint struct {
	ID               string     `json:"id"`
	JobID            *string    `json:"job_id,omitempty"`
	PolicyID         *string    `json:"policy_id,omitempty"`
	ServerID         string     `json:"server_id"`
	DestinationID    string     `json:"destination_id"`
	SnapshotID       string     `json:"snapshot_id"`
	Kind             string     `json:"kind"`
	Paths            []string   `json:"paths"`
	SizeBytes        int64      `json:"size_bytes"`
	AddedBytes       int64      `json:"added_bytes"`
	FileCount        int64      `json:"file_count"`
	Verification     string     `json:"verification"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
	Locked           bool       `json:"locked"`
	LockReason       string     `json:"lock_reason"`
	LockedBy         string     `json:"locked_by"`
	Status           string     `json:"status"`
	PruneOperationID *string    `json:"prune_operation_id,omitempty"`
	PrunedAt         *time.Time `json:"pruned_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

const rpCols = `id,job_id,policy_id,server_id,destination_id,snapshot_id,kind,array_to_json(paths)::text,size_bytes,added_bytes,file_count,
verification,verified_at,locked,lock_reason,locked_by,status,prune_operation_id,pruned_at,created_at`

func scanRP(r scanner) (RecoveryPoint, error) {
	var p RecoveryPoint
	var paths string
	err := r.Scan(&p.ID, &p.JobID, &p.PolicyID, &p.ServerID, &p.DestinationID, &p.SnapshotID, &p.Kind, &paths, &p.SizeBytes, &p.AddedBytes,
		&p.FileCount, &p.Verification, &p.VerifiedAt, &p.Locked, &p.LockReason, &p.LockedBy, &p.Status, &p.PruneOperationID, &p.PrunedAt, &p.CreatedAt)
	p.Paths = jsonStrings(paths)
	return p, err
}

func (s *Store) CreateRecoveryPoint(ctx context.Context, p RecoveryPoint) (RecoveryPoint, error) {
	p.ID = uuid.NewString()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_recovery_points (id,job_id,policy_id,server_id,destination_id,snapshot_id,kind,paths,size_bytes,added_bytes,file_count)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (destination_id,snapshot_id) DO NOTHING`,
		p.ID, p.JobID, p.PolicyID, p.ServerID, p.DestinationID, p.SnapshotID, p.Kind, pgTextArray(p.Paths), p.SizeBytes, p.AddedBytes, p.FileCount)
	if err != nil {
		return p, err
	}
	_ = s.RefreshDestinationUsage(ctx, p.DestinationID)
	return p, nil
}

type RPFilter struct {
	ServerID, DestinationID, PolicyID string
	IncludePruned                     bool
	Limit                             int
}

func (s *Store) ListRecoveryPoints(ctx context.Context, f RPFilter) ([]RecoveryPoint, error) {
	if f.Limit <= 0 || f.Limit > 2000 {
		f.Limit = 500
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+rpCols+` FROM backup_recovery_points WHERE ($1='' OR server_id::text=$1) AND ($2='' OR destination_id::text=$2)
AND ($3='' OR policy_id::text=$3) AND ($4 OR status<>'pruned') ORDER BY created_at DESC LIMIT $5`, f.ServerID, f.DestinationID, f.PolicyID, f.IncludePruned, f.Limit)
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

func (s *Store) GetRecoveryPoint(ctx context.Context, id string) (RecoveryPoint, error) {
	if _, err := uuid.Parse(id); err != nil {
		return RecoveryPoint{}, ErrNotFound
	}
	p, err := scanRP(s.DB.QueryRowContext(ctx, `SELECT `+rpCols+` FROM backup_recovery_points WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// SetJobRecoveryPointsVerification records a verification outcome on every
// recovery point a job created (multi-database / multi-volume jobs create
// one snapshot per target).
func (s *Store) SetJobRecoveryPointsVerification(ctx context.Context, jobID, v string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET verification=$2,verified_at=now() WHERE job_id=$1 AND status<>'pruned'`, jobID, v)
	return err
}

// StartRecoveryPointCheck links an on-demand integrity check to its point.
func (s *Store) StartRecoveryPointCheck(ctx context.Context, id, opID string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET verify_operation_id=$2 WHERE id=$1`, id, opID)
	return err
}

// PointCheck is an in-flight on-demand check of one recovery point.
type PointCheck struct{ PointID, ServerID, OperationID string }

func (s *Store) RecoveryPointChecks(ctx context.Context) ([]PointCheck, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id::text, server_id::text, verify_operation_id::text FROM backup_recovery_points WHERE verify_operation_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PointCheck{}
	for rows.Next() {
		var c PointCheck
		if err := rows.Scan(&c.PointID, &c.ServerID, &c.OperationID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FinishRecoveryPointCheck clears the link and, when v is non-empty, records
// the outcome. It only applies while opID is still the point's current check.
func (s *Store) FinishRecoveryPointCheck(ctx context.Context, id, opID, v string) error {
	if v == "" {
		_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET verify_operation_id=NULL WHERE id=$1 AND verify_operation_id=$2`, id, opID)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET verification=$3,verified_at=now(),verify_operation_id=NULL WHERE id=$1 AND verify_operation_id=$2`, id, opID, v)
	return err
}

// LockRecoveryPoint locks or unlocks a point. Locking is refused with
// ErrConflict once the point has been claimed for pruning; the status check
// and the update are one statement, so it cannot race the retention claim.
func (s *Store) LockRecoveryPoint(ctx context.Context, id string, locked bool, reason, by string) (RecoveryPoint, error) {
	if !locked {
		reason, by = "", ""
	}
	q := `UPDATE backup_recovery_points SET locked=$2,lock_reason=$3,locked_by=$4 WHERE id=$1 AND status<>'pruned'`
	if locked {
		q = `UPDATE backup_recovery_points SET locked=$2,lock_reason=$3,locked_by=$4 WHERE id=$1 AND status='available'`
	}
	ok, err := affected(s.DB.ExecContext(ctx, q, id, locked, truncate(reason, 500), by))
	if err != nil {
		return RecoveryPoint{}, err
	}
	if !ok {
		p, gerr := s.GetRecoveryPoint(ctx, id)
		if gerr == nil && p.Status == "pruning" {
			return p, ErrConflict
		}
		return RecoveryPoint{}, ErrNotFound
	}
	return s.GetRecoveryPoint(ctx, id)
}

// PruneClaim is a set of recovery points atomically claimed for deletion.
type PruneClaim struct {
	IDs, SnapshotIDs []string
}

// ClaimForPruning atomically moves the given points from available to
// pruning, skipping any that are locked (or no longer available) at that
// instant. Only the returned snapshots may be sent to backup.forget: a lock
// placed afterwards is refused because the point is no longer available.
func (s *Store) ClaimForPruning(ctx context.Context, ids []string) (PruneClaim, error) {
	var c PruneClaim
	rows, err := s.DB.QueryContext(ctx, `UPDATE backup_recovery_points SET status='pruning',prune_operation_id=NULL,prune_claimed_at=now()
WHERE id = ANY($1::uuid[]) AND NOT locked AND status='available' RETURNING id::text, snapshot_id`, pgUUIDArray(ids))
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, snap string
		if err := rows.Scan(&id, &snap); err != nil {
			return c, err
		}
		c.IDs = append(c.IDs, id)
		c.SnapshotIDs = append(c.SnapshotIDs, snap)
	}
	return c, rows.Err()
}

// AttachPruneOperation records the forget operation for claimed points.
func (s *Store) AttachPruneOperation(ctx context.Context, ids []string, opID string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET prune_operation_id=$2 WHERE id = ANY($1::uuid[]) AND status='pruning' AND prune_operation_id IS NULL`, pgUUIDArray(ids), opID)
	return err
}

// ReleasePruneClaim returns claimed points to available (queueing failed).
func (s *Store) ReleasePruneClaim(ctx context.Context, ids []string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET status='available',prune_claimed_at=NULL WHERE id = ANY($1::uuid[]) AND status='pruning' AND prune_operation_id IS NULL`, pgUUIDArray(ids))
	return err
}

// ReleaseStalePruneClaims frees claims whose operation was never attached
// (the process stopped between claiming and queueing).
func (s *Store) ReleaseStalePruneClaims(ctx context.Context, olderThan time.Duration) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_recovery_points SET status='available',prune_claimed_at=NULL
WHERE status='pruning' AND prune_operation_id IS NULL AND prune_claimed_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
	return err
}

// PruningOperations returns operation ids of in-flight forget runs.
func (s *Store) PruningOperations(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT prune_operation_id::text, server_id::text FROM backup_recovery_points WHERE status='pruning' AND prune_operation_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var op, srv string
		if err := rows.Scan(&op, &srv); err != nil {
			return nil, err
		}
		out[op] = srv
	}
	return out, rows.Err()
}

func (s *Store) FinishPruning(ctx context.Context, opID string, ok bool) error {
	q := `UPDATE backup_recovery_points SET status='available',prune_operation_id=NULL,prune_claimed_at=NULL WHERE prune_operation_id=$1 AND status='pruning'`
	if ok {
		q = `UPDATE backup_recovery_points SET status='pruned',pruned_at=now() WHERE prune_operation_id=$1 AND status='pruning'`
	}
	_, err := s.DB.ExecContext(ctx, q, opID)
	return err
}

// BackupEngineLock is the advisory lock held by whichever process runs a backup engine tick.
const backupEngineLock = 7_420_710

// WithBackupEngineLock runs fn while holding the backup engine advisory lock,
// so API replicas and the worker never dispatch or prune concurrently. ran is
// false when another process holds the lock.
func (s *Store) WithBackupEngineLock(ctx context.Context, fn func() error) (ran bool, err error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, backupEngineLock).Scan(&got); err != nil {
		return false, err
	}
	if !got {
		return false, nil
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, backupEngineLock)
	return true, fn()
}

// ---------------------------------------------------------------- notifications & stats

type BackupNotification struct {
	ID        string     `json:"id"`
	JobID     *string    `json:"job_id,omitempty"`
	ServerID  *string    `json:"server_id,omitempty"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Message   string     `json:"message"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

func (s *Store) AddBackupNotification(ctx context.Context, jobID, serverID, kind, title, msg string) error {
	var j, sv any
	if jobID != "" {
		j = jobID
	}
	if serverID != "" {
		sv = serverID
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_notifications (id,job_id,server_id,kind,title,message) VALUES ($1,$2,$3,$4,$5,$6)`,
		uuid.NewString(), j, sv, kind, truncate(title, 300), truncate(msg, 2000))
	return err
}

func (s *Store) ListBackupNotifications(ctx context.Context, limit int) ([]BackupNotification, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,job_id,server_id,kind,title,message,created_at,read_at FROM backup_notifications ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupNotification{}
	for rows.Next() {
		var n BackupNotification
		if err := rows.Scan(&n.ID, &n.JobID, &n.ServerID, &n.Kind, &n.Title, &n.Message, &n.CreatedAt, &n.ReadAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) ReadBackupNotifications(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE backup_notifications SET read_at=now() WHERE read_at IS NULL`)
	return err
}

type BackupStats struct {
	Destinations   int        `json:"destinations"`
	Policies       int        `json:"policies"`
	RecoveryPoints int        `json:"recovery_points"`
	StoredBytes    int64      `json:"stored_bytes"`
	Running        int        `json:"running"`
	Failed24h      int        `json:"failed_24h"`
	Succeeded24h   int        `json:"succeeded_24h"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
}

func (s *Store) BackupStats(ctx context.Context, serverID string) (BackupStats, error) {
	var st BackupStats
	err := s.DB.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM backup_destinations),
 (SELECT count(*) FROM backup_policies),
 (SELECT count(*) FROM backup_recovery_points WHERE status<>'pruned' AND ($1='' OR server_id::text=$1)),
 COALESCE((SELECT sum(added_bytes) FROM backup_recovery_points WHERE status<>'pruned' AND ($1='' OR server_id::text=$1)),0),
 (SELECT count(*) FROM backup_jobs WHERE status IN ('running','verifying') AND ($1='' OR server_id::text=$1)),
 (SELECT count(*) FROM backup_jobs WHERE status='failed' AND finished_at>now()-interval '24 hours' AND ($1='' OR server_id::text=$1)),
 (SELECT count(*) FROM backup_jobs WHERE status='succeeded' AND finished_at>now()-interval '24 hours' AND ($1='' OR server_id::text=$1)),
 (SELECT max(finished_at) FROM backup_jobs WHERE status='succeeded' AND ($1='' OR server_id::text=$1))`, serverID).Scan(
		&st.Destinations, &st.Policies, &st.RecoveryPoints, &st.StoredBytes, &st.Running, &st.Failed24h, &st.Succeeded24h, &st.LastSuccessAt)
	return st, err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
