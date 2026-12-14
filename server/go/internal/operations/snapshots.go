package operations

// Phase 8: filesystem snapshots (ZFS, LVM, Btrfs).

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var (
	snapProviders = map[string]bool{"zfs": true, "lvm": true, "btrfs": true}
	snapKinds     = map[string]bool{"local_fs": true, "vm": true, "cloud_provider": true}
	// ZFS dataset (pool/fs), LVM VG/LV, or absolute Btrfs subvolume path.
	snapVolume = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9_./:-]{0,254}$`)
)

// SnapshotParams configures snapshot.create/rollback/delete.
type SnapshotParams struct {
	SnapshotID  string `json:"snapshot_id"`
	Kind        string `json:"kind"`
	Provider    string `json:"provider"`
	Volume      string `json:"volume"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// SnapshotListParams configures snapshot.list.
type SnapshotListParams struct {
	Kind     string `json:"kind"`
	Provider string `json:"provider"`
}

func validSnap(v SnapshotParams) bool {
	return bkUUID.MatchString(v.SnapshotID) && snapKinds[v.Kind] && snapProviders[v.Provider] &&
		snapVolume.MatchString(v.Volume) && !strings.Contains(v.Volume, "..") && bkName.MatchString(v.Name) && len(v.Description) <= 500
}

func validateSnapshotCreate(p json.RawMessage) (json.RawMessage, error) {
	var v SnapshotParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !validSnap(v) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateSnapshotAction(p json.RawMessage) (json.RawMessage, error) {
	var v SnapshotParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	v.Description = ""
	if !validSnap(v) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func validateSnapshotList(p json.RawMessage) (json.RawMessage, error) {
	var v SnapshotListParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if (v.Kind != "" && !snapKinds[v.Kind]) || (v.Provider != "" && !snapProviders[v.Provider]) {
		return nil, ErrParams
	}
	return json.Marshal(v)
}

func init() {
	for _, d := range []Definition{
		{Type: "snapshot.create", Title: "Create snapshot", Description: "Creates a point-in-time ZFS, LVM or Btrfs snapshot.",
			Privileged: true, DefaultTimeout: 10 * time.Minute, MaxTimeout: time.Hour, validate: validateSnapshotCreate},
		{Type: "snapshot.rollback", Title: "Roll back to snapshot", Description: "Reverts a volume to a snapshot. Changes made after the snapshot are lost.",
			Privileged: true, Destructive: true, DefaultTimeout: 30 * time.Minute, MaxTimeout: 2 * time.Hour, validate: validateSnapshotAction},
		{Type: "snapshot.delete", Title: "Delete snapshot", Description: "Destroys a snapshot.",
			Privileged: true, Destructive: true, DefaultTimeout: 10 * time.Minute, MaxTimeout: time.Hour, validate: validateSnapshotAction},
		{Type: "snapshot.list", Title: "List snapshots", Description: "Lists ZFS, LVM and Btrfs snapshots on the server.",
			Privileged: true, ReadOnly: true, DefaultTimeout: 2 * time.Minute, MaxTimeout: 10 * time.Minute, validate: validateSnapshotList},
	} {
		registry[d.Type] = d
	}
}
