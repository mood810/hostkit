package operations

// Phase 8: restore operations. Like backups, parameters never contain
// repository credentials; the agent fetches them while the operation runs.

import (
	"encoding/json"
	"strings"
	"time"
)

var (
	rsKinds = map[string]bool{"full": true, "directory": true, "file": true, "postgres": true, "mysql": true, "docker_volume": true, "config": true}
	rsModes = map[string]bool{"original": true, "alternate": true}
)

// RestorePreflightParams configures restore.preflight.
type RestorePreflightParams struct {
	JobID         string   `json:"job_id,omitempty"`
	DestinationID string   `json:"destination_id"`
	SnapshotID    string   `json:"snapshot_id"`
	Mode          string   `json:"mode"`
	TargetPath    string   `json:"target_path"`
	Paths         []string `json:"paths"`
	SizeBytes     int64    `json:"size_bytes"`
	Overwrite     bool     `json:"overwrite"`
	Kind          string   `json:"kind,omitempty"`
}

// RestoreRunParams configures restore.run.
type RestoreRunParams struct {
	JobID          string   `json:"job_id"`
	DestinationID  string   `json:"destination_id"`
	SnapshotID     string   `json:"snapshot_id"`
	Kind           string   `json:"kind"`
	Mode           string   `json:"mode"`
	TargetPath     string   `json:"target_path"`
	Paths          []string `json:"paths"`
	Targets        []string `json:"targets"`
	TargetDatabase string   `json:"target_database"`
	Overwrite      bool     `json:"overwrite"`
}

// RestoreTestParams configures restore.test.
type RestoreTestParams struct {
	TestID        string `json:"test_id"`
	DestinationID string `json:"destination_id"`
	SnapshotID    string `json:"snapshot_id"`
	Kind          string `json:"kind"`
	SandboxDir    string `json:"sandbox_dir"`
}

func validRestorePaths(target string, paths []string) bool {
	if target != "" && (!bkPath.MatchString(target) || strings.Contains(target, "..")) {
		return false
	}
	if len(paths) > 100 {
		return false
	}
	for _, p := range paths {
		if !bkPath.MatchString(p) || strings.Contains(p, "..") {
			return false
		}
	}
	return true
}

func validateRestorePreflight(p json.RawMessage) (json.RawMessage, error) {
	var v RestorePreflightParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if (v.JobID != "" && !bkUUID.MatchString(v.JobID)) || !bkUUID.MatchString(v.DestinationID) || !bkSnap.MatchString(v.SnapshotID) ||
		!rsModes[v.Mode] || v.SizeBytes < 0 || !validRestorePaths(v.TargetPath, v.Paths) {
		return nil, ErrParams
	}
	if v.Mode == "alternate" && v.TargetPath == "" {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateRestoreRun(p json.RawMessage) (json.RawMessage, error) {
	var v RestoreRunParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !bkUUID.MatchString(v.JobID) || !bkUUID.MatchString(v.DestinationID) || !bkSnap.MatchString(v.SnapshotID) ||
		!rsKinds[v.Kind] || !rsModes[v.Mode] || !validRestorePaths(v.TargetPath, v.Paths) || len(v.Targets) > 100 {
		return nil, ErrParams
	}
	if v.Mode == "alternate" && v.TargetPath == "" {
		return nil, ErrParams
	}
	for _, t := range v.Targets {
		if !bkName.MatchString(t) {
			return nil, ErrParams
		}
	}
	if v.TargetDatabase != "" && !bkName.MatchString(v.TargetDatabase) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateRestoreTest(p json.RawMessage) (json.RawMessage, error) {
	var v RestoreTestParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !bkUUID.MatchString(v.TestID) || !bkUUID.MatchString(v.DestinationID) || !bkSnap.MatchString(v.SnapshotID) || v.Kind == "" || len(v.Kind) > 32 {
		return nil, ErrParams
	}
	if v.SandboxDir != "" && (!strings.HasPrefix(v.SandboxDir, "/tmp/hostkit-restore-test-") || !bkPath.MatchString(v.SandboxDir) || strings.Contains(v.SandboxDir, "..")) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

// IsRestoreOperation reports whether an operation type may receive repository credentials for a restore.
func IsRestoreOperation(t string) bool { return strings.HasPrefix(t, "restore.") }

func init() {
	for _, d := range []Definition{
		{Type: "restore.preflight", Title: "Restore preflight check", Description: "Checks free disk space, target write permissions and file conflicts before a restore.",
			Privileged: true, ReadOnly: true, DefaultTimeout: 5 * time.Minute, MaxTimeout: 15 * time.Minute, validate: validateRestorePreflight},
		{Type: "restore.run", Title: "Restore from backup", Description: "Restores files, directories or databases from an encrypted recovery point.",
			Privileged: true, Destructive: true, DefaultTimeout: 6 * time.Hour, MaxTimeout: 24 * time.Hour, validate: validateRestoreRun},
		{Type: "restore.test", Title: "Test restore", Description: "Restores a recovery point into an isolated sandbox, verifies checksums and removes the sandbox.",
			Privileged: true, ReadOnly: true, DefaultTimeout: 2 * time.Hour, MaxTimeout: 12 * time.Hour, validate: validateRestoreTest},
	} {
		registry[d.Type] = d
	}
}
