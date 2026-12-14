package store

// Phase 8: point-in-time snapshots (local filesystem, VM, cloud provider).

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Snapshot struct {
	ID          string     `json:"id"`
	ServerID    string     `json:"server_id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Provider    string     `json:"provider"`
	Volume      string     `json:"volume"`
	ExternalID  string     `json:"external_id"`
	SizeBytes   int64      `json:"size_bytes"`
	Status      string     `json:"status"`
	OperationID *string    `json:"operation_id,omitempty"`
	Description string     `json:"description"`
	Error       string     `json:"error"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

const snapCols = `id,server_id,name,kind,provider,volume,external_id,size_bytes,status,operation_id,description,error,expires_at,created_by,created_at,updated_at`

func scanSnapshot(r scanner) (Snapshot, error) {
	var s Snapshot
	err := r.Scan(&s.ID, &s.ServerID, &s.Name, &s.Kind, &s.Provider, &s.Volume, &s.ExternalID, &s.SizeBytes, &s.Status, &s.OperationID,
		&s.Description, &s.Error, &s.ExpiresAt, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

func (s *Store) CreateSnapshot(ctx context.Context, sn *Snapshot) error {
	sn.ID = uuid.NewString()
	if sn.Status == "" {
		sn.Status = "creating"
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO snapshots (id,server_id,name,kind,provider,volume,external_id,size_bytes,status,description,expires_at,created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, sn.ID, sn.ServerID, sn.Name, sn.Kind, sn.Provider, sn.Volume, sn.ExternalID, sn.SizeBytes,
		sn.Status, sn.Description, sn.ExpiresAt, sn.CreatedBy)
	if err != nil {
		if strings.Contains(err.Error(), "snapshots_name_idx") {
			return ErrConflict
		}
		return err
	}
	cur, err := s.GetSnapshot(ctx, sn.ID)
	if err == nil {
		*sn = *cur
	}
	return err
}

func (s *Store) GetSnapshot(ctx context.Context, id string) (*Snapshot, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	sn, err := scanSnapshot(s.DB.QueryRowContext(ctx, `SELECT `+snapCols+` FROM snapshots WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sn, nil
}

// ListSnapshots lists non-deleted snapshots of a server (optionally one kind).
func (s *Store) ListSnapshots(ctx context.Context, serverID string, kind string) ([]Snapshot, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+snapCols+` FROM snapshots WHERE ($1='' OR server_id::text=$1) AND ($2='' OR kind=$2)
AND status<>'deleted' ORDER BY created_at DESC LIMIT 500`, serverID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// SetSnapshotOperation records the operation working on a snapshot and its transitional status.
func (s *Store) SetSnapshotOperation(ctx context.Context, id, status, opID string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE snapshots SET status=$2,operation_id=$3,error='',updated_at=now() WHERE id=$1`, id, status, opID)
	return err
}

// SnapshotsInFlight returns snapshots with a transitional status and an operation.
func (s *Store) SnapshotsInFlight(ctx context.Context) ([]Snapshot, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+snapCols+` FROM snapshots WHERE status IN ('creating','restoring','deleting') AND operation_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// UpdateSnapshotStatus records an outcome. Zero size / empty external id keep the stored values.
func (s *Store) UpdateSnapshotStatus(ctx context.Context, id string, status string, sizeBytes int64, extID, errStr string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE snapshots SET status=$2,size_bytes=CASE WHEN $3>0 THEN $3 ELSE size_bytes END,
external_id=CASE WHEN $4='' THEN external_id ELSE $4 END,error=$5,updated_at=now() WHERE id=$1`, id, status, sizeBytes, extID, truncate(errStr, 2000))
	return err
}

// DeleteSnapshot marks a snapshot deleted.
func (s *Store) DeleteSnapshot(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	ok, err := affected(s.DB.ExecContext(ctx, `UPDATE snapshots SET status='deleted',operation_id=NULL,updated_at=now() WHERE id=$1 AND status<>'deleted'`, id))
	if err == nil && !ok {
		return ErrNotFound
	}
	return err
}
