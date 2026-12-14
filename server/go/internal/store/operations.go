package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/operations"
)

// ErrConflict is returned when an operation is not in a state that allows
// the requested change (e.g. cancelling a finished operation).
var ErrConflict = errors.New("conflict")

// Operation is a durable operation/job record.
type Operation struct {
	ID                string          `json:"id"`
	ServerID          string          `json:"server_id"`
	Type              string          `json:"type"`
	Params            json.RawMessage `json:"params"`
	Status            string          `json:"status"`
	Progress          int             `json:"progress"`
	Message           string          `json:"message"`
	RequestedBy       string          `json:"requested_by"`
	RequestedByUserID *string         `json:"requested_by_user_id,omitempty"`
	TimeoutSeconds    int             `json:"timeout_seconds"`
	Attempt           int             `json:"attempt"`
	RetryOf           *string         `json:"retry_of,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	DispatchedAt      *time.Time      `json:"dispatched_at,omitempty"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	CompletedAt       *time.Time      `json:"completed_at,omitempty"`
	DeadlineAt        time.Time       `json:"deadline_at"`
	CancelRequestedAt *time.Time      `json:"cancel_requested_at,omitempty"`
	CancelRequestedBy string          `json:"cancel_requested_by,omitempty"`
	OutputSummary     string          `json:"output_summary,omitempty"`
	Result            json.RawMessage `json:"result,omitempty"`
	Error             string          `json:"error,omitempty"`
}

// OperationEvent is one entry of an operation's timeline.
type OperationEvent struct {
	ID        int64     `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Kind      string    `json:"kind"`
	Status    *string   `json:"status,omitempty"`
	Progress  *int      `json:"progress,omitempty"`
	Message   string    `json:"message"`
	Actor     string    `json:"actor"`
}

const opCols = `id,server_id,type,params,status,progress,message,requested_by,requested_by_user_id,timeout_seconds,attempt,retry_of,
created_at,updated_at,dispatched_at,started_at,completed_at,deadline_at,cancel_requested_at,cancel_requested_by,output_summary,result,error`

// opListCols omits the potentially large output and result.
const opListCols = `id,server_id,type,params,status,progress,message,requested_by,requested_by_user_id,timeout_seconds,attempt,retry_of,
created_at,updated_at,dispatched_at,started_at,completed_at,deadline_at,cancel_requested_at,cancel_requested_by,''::text,NULL::jsonb,error`

type scanner interface{ Scan(...any) error }

func scanOperation(row scanner) (Operation, error) {
	var o Operation
	var params, result []byte
	err := row.Scan(&o.ID, &o.ServerID, &o.Type, &params, &o.Status, &o.Progress, &o.Message, &o.RequestedBy, &o.RequestedByUserID,
		&o.TimeoutSeconds, &o.Attempt, &o.RetryOf, &o.CreatedAt, &o.UpdatedAt, &o.DispatchedAt, &o.StartedAt, &o.CompletedAt,
		&o.DeadlineAt, &o.CancelRequestedAt, &o.CancelRequestedBy, &o.OutputSummary, &result, &o.Error)
	if err != nil {
		return o, err
	}
	o.Params = json.RawMessage(params)
	if len(result) > 0 {
		o.Result = json.RawMessage(result)
	}
	return o, nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func auditExec(ctx context.Context, x execer, actor, action, serverID string, meta map[string]any) error {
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
	_, err = x.ExecContext(ctx, `INSERT INTO audit_events(actor,action,server_id,metadata) VALUES($1,$2,$3,$4)`, actor, action, sid, string(b))
	return err
}

func opEvent(ctx context.Context, x execer, opID string, at time.Time, kind string, status *string, progress *int, msg, actor string) error {
	_, err := x.ExecContext(ctx, `INSERT INTO operation_events(operation_id,created_at,kind,status,progress,message,actor) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		opID, at, kind, status, progress, msg, actor)
	return err
}

func strp(s string) *string { return &s }

func merge(base map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// NewOperation is a validated operation request.
type NewOperation struct {
	ServerID       string
	Type           string
	Params         json.RawMessage
	Timeout        time.Duration
	RequestedBy    string
	UserID         string
	IdempotencyKey string
	RetryOf        string
	Attempt        int
	// QueueTTL bounds how long the operation may wait for the agent.
	QueueTTL time.Duration
	// AuditMeta is merged into the audit record (e.g. remote address).
	AuditMeta map[string]any
}

// CreateOperation inserts a queued operation together with its first event
// and audit record. With an idempotency key, a repeated request returns the
// existing operation and created=false.
func (s *Store) CreateOperation(ctx context.Context, n NewOperation, now time.Time) (Operation, bool, error) {
	if n.Attempt < 1 {
		n.Attempt = 1
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()

	var key, userID, retryOf any
	if n.IdempotencyKey != "" {
		key = n.IdempotencyKey
	}
	if n.UserID != "" {
		userID = n.UserID
	}
	if n.RetryOf != "" {
		retryOf = n.RetryOf
	}
	id := uuid.NewString()
	op, err := scanOperation(tx.QueryRowContext(ctx, `INSERT INTO operation_jobs
 (id,server_id,type,params,status,requested_by,requested_by_user_id,idempotency_key,timeout_seconds,attempt,retry_of,created_at,updated_at,deadline_at)
 VALUES($1,$2,$3,$4,'queued',$5,$6,$7,$8,$9,$10,$11,$11,$12)
 ON CONFLICT (server_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
 RETURNING `+opCols,
		id, n.ServerID, n.Type, string(n.Params), n.RequestedBy, userID, key, int(n.Timeout/time.Second), n.Attempt, retryOf, now, now.Add(n.QueueTTL)))
	if errors.Is(err, sql.ErrNoRows) && n.IdempotencyKey != "" {
		// Replay of an earlier request with the same key.
		existing, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE server_id=$1 AND idempotency_key=$2`, n.ServerID, n.IdempotencyKey))
		if err != nil {
			return Operation{}, false, err
		}
		return existing, false, tx.Commit()
	}
	if err != nil {
		return Operation{}, false, err
	}
	msg := "queued for the agent"
	if n.RetryOf != "" {
		msg = fmt.Sprintf("retry (attempt %d) of operation %s", n.Attempt, n.RetryOf)
	}
	if err := opEvent(ctx, tx, op.ID, now, "status", strp(string(operations.Queued)), nil, msg, n.RequestedBy); err != nil {
		return Operation{}, false, err
	}
	meta := merge(map[string]any{"operation_id": op.ID, "type": op.Type, "attempt": op.Attempt, "timeout_seconds": op.TimeoutSeconds}, n.AuditMeta)
	if n.RetryOf != "" {
		meta["retry_of"] = n.RetryOf
	}
	if n.UserID != "" {
		meta["user_id"] = n.UserID
	}
	if err := auditExec(ctx, tx, n.RequestedBy, "operation.created", n.ServerID, meta); err != nil {
		return Operation{}, false, err
	}
	return op, true, tx.Commit()
}

// ActiveOperationCount returns how many operations are in flight for a server.
func (s *Store) ActiveOperationCount(ctx context.Context, serverID string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM operation_jobs WHERE server_id=$1 AND status IN ('queued','pending','running')`, serverID).Scan(&n)
	return n, err
}

// GetOperation returns one operation of a server. Operations of other servers
// are reported as not found.
func (s *Store) GetOperation(ctx context.Context, serverID, id string) (Operation, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Operation{}, ErrNotFound
	}
	op, err := scanOperation(s.DB.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE id=$1 AND server_id=$2`, id, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return op, ErrNotFound
	}
	return op, err
}

// OperationFilter narrows ListOperations.
type OperationFilter struct {
	Status string
	Type   string
	// Active selects queued/pending/running only.
	Active bool
	Limit  int
	// Before is an operation ID cursor: only older operations are returned.
	Before string
}

// ListOperations returns a server's operations, newest first, without
// output and result bodies.
func (s *Store) ListOperations(ctx context.Context, serverID string, f OperationFilter) ([]Operation, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	q := `SELECT ` + opListCols + ` FROM operation_jobs WHERE server_id=$1`
	args := []any{serverID}
	add := func(cond string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(" AND "+cond, len(args))
	}
	if f.Status != "" {
		add("status=$%d", f.Status)
	}
	if f.Active {
		q += ` AND status IN ('queued','pending','running')`
	}
	if f.Type != "" {
		add("type=$%d", f.Type)
	}
	if f.Before != "" {
		if _, err := uuid.Parse(f.Before); err != nil {
			return nil, fmt.Errorf("invalid cursor")
		}
		add("(created_at,id) < (SELECT created_at,id FROM operation_jobs WHERE id=$%d)", f.Before)
	}
	args = append(args, f.Limit)
	q += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Operation{}
	for rows.Next() {
		op, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// OperationEvents returns the timeline of an operation, oldest first.
func (s *Store) OperationEvents(ctx context.Context, opID string) ([]OperationEvent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,created_at,kind,status,progress,message,actor FROM operation_events WHERE operation_id=$1 ORDER BY id LIMIT 1000`, opID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperationEvent{}
	for rows.Next() {
		var e OperationEvent
		if err := rows.Scan(&e.ID, &e.CreatedAt, &e.Kind, &e.Status, &e.Progress, &e.Message, &e.Actor); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RequestCancel cancels a queued operation immediately, or flags a delivered
// one so the agent stops it cooperatively. Finished operations return
// ErrConflict; repeated requests are idempotent.
func (s *Store) RequestCancel(ctx context.Context, serverID, id, actor string, meta map[string]any, now time.Time) (Operation, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Operation{}, ErrNotFound
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE id=$1 AND server_id=$2 FOR UPDATE`, id, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return op, ErrNotFound
	}
	if err != nil {
		return op, err
	}
	st := operations.Status(op.Status)
	if st.Terminal() {
		return op, ErrConflict
	}
	if op.CancelRequestedAt != nil {
		return op, tx.Commit()
	}
	meta = merge(map[string]any{"operation_id": op.ID, "type": op.Type, "previous_status": op.Status}, meta)
	if st == operations.Queued {
		if _, err := tx.ExecContext(ctx, `UPDATE operation_jobs SET status='cancelled', completed_at=$2, updated_at=$2, cancel_requested_at=$2, cancel_requested_by=$3,
 message='cancelled before delivery to the agent' WHERE id=$1`, id, now, actor); err != nil {
			return op, err
		}
		if err := opEvent(ctx, tx, id, now, "status", strp(string(operations.Cancelled)), nil, "cancelled before delivery to the agent", actor); err != nil {
			return op, err
		}
		if err := auditExec(ctx, tx, actor, "operation.cancelled", serverID, meta); err != nil {
			return op, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE operation_jobs SET cancel_requested_at=$2, cancel_requested_by=$3, updated_at=$2 WHERE id=$1`, id, now, actor); err != nil {
			return op, err
		}
		if err := opEvent(ctx, tx, id, now, "cancel_requested", nil, nil, "cancellation requested; waiting for the agent to stop the operation", actor); err != nil {
			return op, err
		}
		if err := auditExec(ctx, tx, actor, "operation.cancel_requested", serverID, meta); err != nil {
			return op, err
		}
	}
	op, err = scanOperation(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE id=$1`, id))
	if err != nil {
		return op, err
	}
	return op, tx.Commit()
}

// ClaimOperations atomically moves up to limit queued operations of the given
// types to pending and returns them for delivery. SKIP LOCKED makes
// concurrent polls deliver each operation exactly once. The execution
// deadline starts at dispatch: timeout plus grace for result delivery.
func (s *Store) ClaimOperations(ctx context.Context, serverID string, types []string, limit int, grace time.Duration, now time.Time) ([]operations.Assignment, error) {
	if limit <= 0 || len(types) == 0 {
		return nil, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `WITH picked AS (
  SELECT id FROM operation_jobs
  WHERE server_id=$1 AND status='queued' AND type = ANY($2) AND cancel_requested_at IS NULL
  ORDER BY created_at, id LIMIT $3 FOR UPDATE SKIP LOCKED)
UPDATE operation_jobs o SET status='pending', dispatched_at=$4::timestamptz, updated_at=$4::timestamptz,
  deadline_at=$4::timestamptz + make_interval(secs => o.timeout_seconds + $5::int)
FROM picked WHERE o.id=picked.id
RETURNING o.id,o.type,o.params,o.timeout_seconds,o.deadline_at,o.attempt,o.created_at`, serverID, types, limit, now, int(grace/time.Second))
	if err != nil {
		return nil, err
	}
	type claimed struct {
		a  operations.Assignment
		at time.Time
	}
	var list []claimed
	for rows.Next() {
		var c claimed
		var params []byte
		if err := rows.Scan(&c.a.ID, &c.a.Type, &params, &c.a.TimeoutSeconds, &c.a.DeadlineAt, &c.a.Attempt, &c.at); err != nil {
			rows.Close()
			return nil, err
		}
		c.a.Params = json.RawMessage(params)
		list = append(list, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]operations.Assignment, 0, len(list))
	for _, c := range list {
		if err := opEvent(ctx, tx, c.a.ID, now, "status", strp(string(operations.Pending)), nil, "delivered to the agent", "agent"); err != nil {
			return nil, err
		}
		out = append(out, c.a)
	}
	// Oldest first.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && list[j].at.Before(list[j-1].at); j-- {
			out[j], out[j-1] = out[j-1], out[j]
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	return out, tx.Commit()
}

// lostAfter is how long a delivered operation may be absent from the agent's
// held list before it is considered lost (agent restart, lost response).
const lostAfter = 30 * time.Second

// ReconcileHeld fails delivered operations that the agent no longer holds,
// e.g. because it restarted mid-operation or never received the delivery.
// It returns the IDs of operations marked failed.
func (s *Store) ReconcileHeld(ctx context.Context, serverID string, held []string, now time.Time) ([]string, error) {
	if held == nil {
		held = []string{}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	const reason = "the agent stopped tracking this operation (agent restart or lost delivery); its outcome is unknown"
	rows, err := tx.QueryContext(ctx, `UPDATE operation_jobs SET status='failed', error=$4, completed_at=$3::timestamptz, updated_at=$3::timestamptz
 WHERE server_id=$1 AND status IN ('pending','running') AND dispatched_at < $3::timestamptz - make_interval(secs => $5::int)
   AND NOT (id::text = ANY($2))
 RETURNING id, type, status`, serverID, held, now, reason, int(lostAfter/time.Second))
	if err != nil {
		return nil, err
	}
	type lost struct{ id, typ string }
	var ls []lost
	for rows.Next() {
		var l lost
		var st string
		if err := rows.Scan(&l.id, &l.typ, &st); err != nil {
			rows.Close()
			return nil, err
		}
		ls = append(ls, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(ls))
	for _, l := range ls {
		if err := opEvent(ctx, tx, l.id, now, "status", strp(string(operations.Failed)), nil, reason, "system"); err != nil {
			return nil, err
		}
		if err := auditExec(ctx, tx, "system", "operation.failed", serverID, map[string]any{"operation_id": l.id, "type": l.typ, "error": reason}); err != nil {
			return nil, err
		}
		ids = append(ids, l.id)
	}
	return ids, tx.Commit()
}

// CancelRequestedAmong returns which of the held operations have a pending
// cancellation request.
func (s *Store) CancelRequestedAmong(ctx context.Context, serverID string, held []string) ([]string, error) {
	out := []string{}
	if len(held) == 0 {
		return out, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM operation_jobs WHERE server_id=$1 AND id::text = ANY($2)
 AND status IN ('pending','running') AND cancel_requested_at IS NOT NULL ORDER BY id`, serverID, held)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ReportOperation applies an agent report. The operation must belong to the
// reporting server. Re-sending the same terminal report is idempotent; any
// other change to a finished operation returns ErrConflict.
func (s *Store) ReportOperation(ctx context.Context, serverID, id string, r operations.Report, now time.Time) (Operation, bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return Operation{}, false, ErrNotFound
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	op, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE id=$1 AND server_id=$2 FOR UPDATE`, id, serverID))
	if errors.Is(err, sql.ErrNoRows) {
		return op, false, ErrNotFound
	}
	if err != nil {
		return op, false, err
	}
	cur := operations.Status(op.Status)
	cancelReq := op.CancelRequestedAt != nil
	if cur.Terminal() {
		if cur == r.Status {
			return op, cancelReq, tx.Commit()
		}
		return op, cancelReq, ErrConflict
	}
	if !operations.CanTransition(cur, r.Status) {
		return op, cancelReq, ErrConflict
	}
	progress := op.Progress
	if r.Progress != nil {
		progress = *r.Progress
	}
	if r.Status == operations.Succeeded {
		progress = 100
	}
	message := op.Message
	if r.Message != "" {
		message = r.Message
	}
	if r.Status.Terminal() {
		var result any
		if len(r.Result) > 0 {
			result = string(r.Result)
		}
		errText := r.Error
		if r.Status == operations.Cancelled && errText == "" && cancelReq {
			errText = ""
		}
		_, err = tx.ExecContext(ctx, `UPDATE operation_jobs SET status=$2, progress=$3, message=$4, started_at=COALESCE(started_at,$5),
 completed_at=$5, updated_at=$5, output_summary=$6, result=$7, error=$8, params=`+scrubParamsSQL+` WHERE id=$1`,
			id, string(r.Status), progress, message, now, r.Output, result, errText)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE operation_jobs SET status=$2, progress=$3, message=$4, started_at=COALESCE(started_at,$5), updated_at=$5 WHERE id=$1`,
			id, string(r.Status), progress, message, now)
	}
	if err != nil {
		return op, cancelReq, err
	}
	evMsg := r.Message
	if r.Status.Terminal() && r.Error != "" {
		evMsg = r.Error
	}
	if cur != r.Status {
		if evMsg == "" {
			evMsg = map[operations.Status]string{
				operations.Running: "started", operations.Succeeded: "completed", operations.Cancelled: "stopped after cancellation request",
			}[r.Status]
		}
		if err := opEvent(ctx, tx, id, now, "status", strp(string(r.Status)), &progress, evMsg, "agent"); err != nil {
			return op, cancelReq, err
		}
	} else if progress != op.Progress || (r.Message != "" && r.Message != op.Message) {
		if err := opEvent(ctx, tx, id, now, "progress", nil, &progress, evMsg, "agent"); err != nil {
			return op, cancelReq, err
		}
	}
	if r.Status.Terminal() {
		meta := map[string]any{"operation_id": id, "type": op.Type}
		for k, v := range operations.FileAuditFields(op.Type, op.Params) {
			meta[k] = v
		}
		if r.Error != "" {
			meta["error"] = trunc(r.Error, 512)
		}
		if op.DispatchedAt != nil {
			meta["duration_ms"] = now.Sub(*op.DispatchedAt).Milliseconds()
		}
		if err := auditExec(ctx, tx, "agent", "operation."+string(r.Status), serverID, meta); err != nil {
			return op, cancelReq, err
		}
	}
	op, err = scanOperation(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM operation_jobs WHERE id=$1`, id))
	if err != nil {
		return op, cancelReq, err
	}
	return op, cancelReq, tx.Commit()
}

// scrubParamsSQL drops uploaded/written file content from params once an
// operation is terminal: the agent no longer needs it, and keeping up to
// 64 KiB per chunk would bloat the table and retain file contents forever.
const scrubParamsSQL = `(CASE WHEN params ? 'content_base64' THEN (params - 'content_base64') ||
 jsonb_build_object('` + operations.ScrubbedContentKey + `', true, 'content_base64_length', length(params->>'content_base64')) ELSE params END)`

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ExpireOperations marks operations past their deadline as timed out: queued
// ones the agent never picked up and delivered ones without a final result.
// It is safe to run concurrently from several processes.
func (s *Store) ExpireOperations(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `WITH expired AS (
  UPDATE operation_jobs SET status='timed_out', completed_at=$1, updated_at=$1, params=`+scrubParamsSQL+`,
    error = CASE WHEN status='queued' THEN 'the agent did not pick up the operation before the queue deadline'
                 ELSE 'no final result from the agent before the execution deadline' END
  WHERE status IN ('queued','pending','running') AND deadline_at < $1
  RETURNING id, server_id, type, error
), ev AS (
  INSERT INTO operation_events(operation_id,created_at,kind,status,message,actor)
  SELECT id, $1, 'status', 'timed_out', error, 'system' FROM expired
)
INSERT INTO audit_events(actor,action,server_id,metadata)
SELECT 'system', 'operation.timed_out', server_id, jsonb_build_object('operation_id', id, 'type', type, 'error', error) FROM expired`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AgentOperationsState is the operations-channel view of a server's agent.
type AgentOperationsState struct {
	ProtocolVersion int                      `json:"protocol_version"`
	Capabilities    *operations.Capabilities `json:"capabilities"`
	CapabilitiesAt  *time.Time               `json:"capabilities_updated_at,omitempty"`
	LastPollAt      *time.Time               `json:"last_poll_at,omitempty"`
	AgentVersion    string                   `json:"agent_version"`
	Revoked         bool                     `json:"agent_disconnected"`
}

// AgentOperations returns the stored capabilities of a server's agent.
func (s *Store) AgentOperations(ctx context.Context, serverID string) (AgentOperationsState, error) {
	var st AgentOperationsState
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT agent_protocol, agent_capabilities, agent_capabilities_at, agent_last_poll_at, agent_version,
 (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) FROM servers WHERE id=$1`, serverID).
		Scan(&st.ProtocolVersion, &raw, &st.CapabilitiesAt, &st.LastPollAt, &st.AgentVersion, &st.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	}
	if err != nil {
		return st, err
	}
	if st.ProtocolVersion > 0 && len(raw) > 2 {
		var c operations.Capabilities
		if json.Unmarshal(raw, &c) == nil {
			st.Capabilities = &c
		}
	}
	return st, nil
}

// RecordAgentPoll stores the agent's capabilities and poll time. A change in
// the advertised operation set is audited.
func (s *Store) RecordAgentPoll(ctx context.Context, serverID string, c operations.Capabilities, now time.Time) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	var changed bool
	var prev []byte
	err = s.DB.QueryRowContext(ctx, `WITH prev AS (SELECT agent_capabilities->'operations' AS ops, agent_protocol FROM servers WHERE id=$1)
UPDATE servers SET agent_last_poll_at=$2, agent_protocol=$3,
  agent_capabilities_at = CASE WHEN agent_capabilities IS DISTINCT FROM $4::jsonb THEN $2 ELSE agent_capabilities_at END,
  agent_capabilities=$4::jsonb
WHERE id=$1
RETURNING (SELECT ops FROM prev) IS DISTINCT FROM ($4::jsonb->'operations') OR (SELECT agent_protocol FROM prev) IS DISTINCT FROM $3,
  COALESCE((SELECT ops FROM prev), 'null'::jsonb)`, serverID, now, c.ProtocolVersion, string(b)).Scan(&changed, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || !changed {
		return err
	}
	var prevOps []string
	_ = json.Unmarshal(prev, &prevOps)
	return auditExec(ctx, s.DB, "agent", "agent.capabilities_changed", serverID, map[string]any{
		"protocol_version": c.ProtocolVersion, "agent_version": c.AgentVersion, "operations": c.Operations, "previous_operations": prevOps,
	})
}

// AuditEvent is an append-only audit record.
type AuditEvent struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	ServerID  *string         `json:"server_id,omitempty"`
	Metadata  json.RawMessage `json:"metadata"`
	CreatedAt time.Time       `json:"created_at"`
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	ServerID    string
	OperationID string
	// ActionPrefix filters by action namespace, e.g. "operation.".
	ActionPrefix string
	Limit        int
	// BeforeID is a cursor: only older records are returned.
	BeforeID int64
}

// ListAudit returns audit records, newest first.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	q := `SELECT id,actor,action,server_id,metadata,created_at FROM audit_events WHERE true`
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		q += fmt.Sprintf(" AND "+cond, len(args))
	}
	if f.ServerID != "" {
		add("server_id=$%d", f.ServerID)
	}
	if f.OperationID != "" {
		add("metadata ? 'operation_id' AND metadata->>'operation_id'=$%d", f.OperationID)
	}
	if f.ActionPrefix != "" {
		add("starts_with(action, $%d)", f.ActionPrefix)
	}
	if f.BeforeID > 0 {
		add("id < $%d", f.BeforeID)
	}
	args = append(args, f.Limit)
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		var meta []byte
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.ServerID, &meta, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Metadata = json.RawMessage(meta)
		out = append(out, e)
	}
	return out, rows.Err()
}
