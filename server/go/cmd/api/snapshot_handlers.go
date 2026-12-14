package main

// Phase 8: filesystem snapshots (ZFS, LVM, Btrfs) per server.

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/store"
)

func (a *API) snapshotRoutes(r chi.Router) {
	r.Get("/servers/{id}/snapshots", a.listSnapshots)
	r.Post("/servers/{id}/snapshots", a.createSnapshot)
	r.Post("/servers/{id}/snapshots/discover", a.discoverSnapshots)
	r.Post("/servers/{id}/snapshots/{snapId}/rollback", a.snapshotAction("rollback"))
	r.Delete("/servers/{id}/snapshots/{snapId}", a.snapshotAction("delete"))
}

func (a *API) listSnapshots(w http.ResponseWriter, r *http.Request) {
	ss, err := a.store.ListSnapshots(r.Context(), chi.URLParam(r, "id"), r.URL.Query().Get("kind"))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"snapshots": ss})
}

func (a *API) createSnapshot(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in struct {
		Kind        string `json:"kind"`
		Provider    string `json:"provider"`
		Volume      string `json:"volume"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	if in.Kind == "" {
		in.Kind = "local_fs"
	}
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	p := operations.SnapshotParams{SnapshotID: "00000000-0000-0000-0000-000000000000", Kind: in.Kind, Provider: in.Provider, Volume: in.Volume, Name: in.Name, Description: in.Description}
	if raw, _ := json.Marshal(p); !validParams("snapshot.create", raw) {
		writeError(w, 400, "invalid snapshot parameters (provider zfs/lvm/btrfs, volume, name)")
		return
	}
	if ok, _, _ := a.serverExists(ctx, id); !ok {
		writeError(w, 404, "server not found")
		return
	}
	sn := &store.Snapshot{ServerID: id, Name: in.Name, Kind: in.Kind, Provider: in.Provider, Volume: in.Volume, Description: in.Description, CreatedBy: a.actor(r)}
	if err := a.store.CreateSnapshot(ctx, sn); err != nil {
		writeError(w, 409, "a snapshot with this name already exists")
		return
	}
	p.SnapshotID = sn.ID
	op, err := a.queueBackupOp(ctx, id, "snapshot.create", p, "user:"+a.actor(r), "")
	if err != nil {
		_ = a.store.UpdateSnapshotStatus(ctx, sn.ID, "failed", 0, "", err.Error())
		writeError(w, 500, "could not queue snapshot")
		return
	}
	_ = a.store.SetSnapshotOperation(ctx, sn.ID, "creating", op.ID)
	got, _ := a.store.GetSnapshot(ctx, sn.ID)
	writeJSON(w, 202, map[string]any{"snapshot": got, "operation": op})
}

func (a *API) snapshotAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.requireRole(w, r, mayManageBackups) {
			return
		}
		ctx := r.Context()
		sn, err := a.store.GetSnapshot(ctx, chi.URLParam(r, "snapId"))
		if err != nil || sn.ServerID != chi.URLParam(r, "id") || sn.Status == "deleted" {
			writeError(w, 404, "snapshot not found")
			return
		}
		if sn.Status != "available" && !(action == "delete" && sn.Status == "failed") {
			writeError(w, 409, "snapshot is "+sn.Status)
			return
		}
		if action == "delete" && sn.Status == "failed" {
			_ = a.store.DeleteSnapshot(ctx, sn.ID)
			writeJSON(w, 200, map[string]bool{"ok": true})
			return
		}
		op, err := a.queueBackupOp(ctx, sn.ServerID, "snapshot."+action, operations.SnapshotParams{SnapshotID: sn.ID, Kind: sn.Kind,
			Provider: sn.Provider, Volume: sn.Volume, Name: sn.Name}, "user:"+a.actor(r), "")
		if err != nil {
			writeError(w, 500, "could not queue "+action)
			return
		}
		status := "restoring"
		if action == "delete" {
			status = "deleting"
		}
		_ = a.store.SetSnapshotOperation(ctx, sn.ID, status, op.ID)
		writeJSON(w, 202, map[string]any{"operation": op})
	}
}

// discoverSnapshots queues snapshot.list so the dashboard can show snapshots
// that exist on the server but were not created here.
func (a *API) discoverSnapshots(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	op, err := a.queueBackupOp(r.Context(), chi.URLParam(r, "id"), "snapshot.list", operations.SnapshotListParams{}, "user:"+a.actor(r), "")
	if err != nil {
		writeError(w, 500, "could not queue snapshot discovery")
		return
	}
	writeJSON(w, 202, map[string]any{"operation": op})
}
