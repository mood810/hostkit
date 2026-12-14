package operations

// Phase 6: maintenance-only operation types.

import (
	"encoding/json"
	"errors"
	"time"
)

// DiskCleanupParams configures system.disk_cleanup.
type DiskCleanupParams struct {
	JournalDays  int  `json:"journal_days"`
	PackageCache bool `json:"package_cache"`
	DockerPrune  bool `json:"docker_prune"`
}

func validateDiskCleanup(p json.RawMessage) (json.RawMessage, error) {
	var v DiskCleanupParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if v.JournalDays == 0 {
		v.JournalDays = 14
	}
	if v.JournalDays < 1 || v.JournalDays > 365 {
		return nil, errors.New("journal_days must be between 1 and 365")
	}
	return marshal(v)
}

func init() {
	registry["system.disk_cleanup"] = Definition{
		Type: "system.disk_cleanup", Title: "Disk cleanup",
		Description: "Cleans the package cache, vacuums journal logs older than N days and optionally prunes unused Docker data.",
		Destructive: true, Privileged: true, DefaultTimeout: 10 * time.Minute, MaxTimeout: 30 * time.Minute, validate: validateDiskCleanup,
	}
}
