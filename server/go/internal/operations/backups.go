package operations

// Phase 7: backup operations. Parameters never contain credentials or
// repository passwords: the agent fetches them for the running operation
// from POST /agents/backups/credentials, which releases them only to the
// authenticated agent of the server the operation belongs to while it runs.

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

var (
	bkPath   = regexp.MustCompile(`^/[A-Za-z0-9._@:+=,/ -]{0,1000}$`)
	bkGlob   = regexp.MustCompile(`^[A-Za-z0-9._@:+=,/*?\[\] -]{1,1000}$`)
	bkName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	bkSnap   = regexp.MustCompile(`^[a-f0-9]{8,64}$`)
	bkUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	bkKinds  = map[string]bool{"filesystem": true, "full": true, "config": true, "postgres": true, "mysql": true, "docker_volumes": true}
)

// BackupRunParams configures backup.run.
type BackupRunParams struct {
	JobID         string   `json:"job_id"`
	Kind          string   `json:"kind"`
	Paths         []string `json:"paths"`
	Excludes      []string `json:"excludes"`
	Targets       []string `json:"targets"`
	Tags          []string `json:"tags"`
	BandwidthKbps int      `json:"bandwidth_kbps"`
}

// BackupRepoParams configures backup.init and backup.check.
type BackupRepoParams struct {
	JobID         string `json:"job_id,omitempty"`
	DestinationID string `json:"destination_id"`
	// ReadDataPercent: share of pack data re-read and authenticated (check).
	ReadDataPercent int    `json:"read_data_percent,omitempty"`
	SnapshotID      string `json:"snapshot_id,omitempty"`
}

// BackupForgetParams configures backup.forget.
type BackupForgetParams struct {
	DestinationID string   `json:"destination_id"`
	SnapshotIDs   []string `json:"snapshot_ids"`
	Prune         bool     `json:"prune"`
}

func validateBackupRun(p json.RawMessage) (json.RawMessage, error) {
	var v BackupRunParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !bkUUID.MatchString(v.JobID) || !bkKinds[v.Kind] {
		return nil, ErrParams
	}
	if len(v.Paths) > 100 || len(v.Excludes) > 250 || len(v.Targets) > 100 || len(v.Tags) > 10 {
		return nil, ErrParams
	}
	for _, s := range v.Paths {
		if !bkPath.MatchString(s) || strings.Contains(s, "..") {
			return nil, errors.New("invalid backup path")
		}
	}
	for _, s := range v.Excludes {
		if !bkGlob.MatchString(s) || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
			return nil, errors.New("invalid exclude pattern")
		}
	}
	for _, s := range append(append([]string{}, v.Targets...), v.Tags...) {
		if !bkName.MatchString(s) {
			return nil, errors.New("invalid target or tag")
		}
	}
	if v.BandwidthKbps < 0 || v.BandwidthKbps > 10_000_000 {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateBackupRepo(p json.RawMessage) (json.RawMessage, error) {
	var v BackupRepoParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !bkUUID.MatchString(v.DestinationID) || (v.JobID != "" && !bkUUID.MatchString(v.JobID)) {
		return nil, ErrParams
	}
	if v.ReadDataPercent < 0 || v.ReadDataPercent > 100 || (v.SnapshotID != "" && !bkSnap.MatchString(v.SnapshotID)) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateBackupForget(p json.RawMessage) (json.RawMessage, error) {
	var v BackupForgetParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !bkUUID.MatchString(v.DestinationID) || len(v.SnapshotIDs) == 0 || len(v.SnapshotIDs) > 500 {
		return nil, ErrParams
	}
	for _, s := range v.SnapshotIDs {
		if !bkSnap.MatchString(s) {
			return nil, ErrParams
		}
	}
	return json.Marshal(v)
}

// IsBackupOperation reports whether an operation type may receive backup credentials.
func IsBackupOperation(t string) bool { return strings.HasPrefix(t, "backup.") }

func init() {
	for _, d := range []Definition{
		{Type: "backup.run", Title: "Run backup", Description: "Creates an encrypted, incremental restic snapshot and uploads it to an off-server destination.",
			Privileged: true, DefaultTimeout: 6 * time.Hour, MaxTimeout: 24 * time.Hour, validate: validateBackupRun},
		{Type: "backup.init", Title: "Test / initialise backup destination", Description: "Verifies credentials and connectivity and initialises the encrypted repository if needed.",
			Privileged: true, DefaultTimeout: 5 * time.Minute, MaxTimeout: 15 * time.Minute, validate: validateBackupRepo},
		{Type: "backup.check", Title: "Verify backup integrity", Description: "Checks repository structure and re-reads and authenticates a share of the stored data.",
			Privileged: true, ReadOnly: true, DefaultTimeout: 2 * time.Hour, MaxTimeout: 12 * time.Hour, validate: validateBackupRepo},
		{Type: "backup.forget", Title: "Expire backups", Description: "Removes snapshots selected by the retention policy and prunes unreferenced data.",
			Privileged: true, Destructive: true, DefaultTimeout: 2 * time.Hour, MaxTimeout: 12 * time.Hour, validate: validateBackupForget},
	} {
		registry[d.Type] = d
	}
}
