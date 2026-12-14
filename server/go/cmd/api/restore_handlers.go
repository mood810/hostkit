package main

// Phase 8: restore API, restore tests and the restore/snapshot monitor loop.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/store"
)

func (a *API) restoreRoutes(r chi.Router) {
	r.Post("/servers/{id}/backups/recovery-points/{rpId}/restore", a.triggerRestore)
	r.Post("/servers/{id}/backups/recovery-points/{rpId}/test", a.triggerRestoreTest)
	r.Get("/restore/jobs", a.listRestoreJobs)
	r.Get("/restore/jobs/{jid}", a.getRestoreJob)
	r.Post("/restore/jobs/{jid}/cancel", a.cancelRestoreJob)
	r.Get("/restore/tests", a.listRestoreTests)
	r.Get("/backups/policies/restore-test-intervals", a.listRestoreTestIntervals)
	r.Put("/backups/policies/{pid}/restore-test-interval", a.setRestoreTestInterval)
}

// rpForServer loads an available recovery point that belongs to the URL server.
func (a *API) rpForServer(w http.ResponseWriter, r *http.Request) (store.RecoveryPoint, bool) {
	p, err := a.store.GetRecoveryPoint(r.Context(), chi.URLParam(r, "rpId"))
	if err != nil || p.Status != "available" || p.ServerID != chi.URLParam(r, "id") {
		writeError(w, 404, "recovery point not found")
		return p, false
	}
	return p, true
}

func restoreKind(k string) string {
	switch k {
	case "postgres", "mysql", "docker_volume", "config", "directory", "file", "full":
		return k
	}
	return "directory"
}

func (a *API) triggerRestore(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	rp, ok := a.rpForServer(w, r)
	if !ok {
		return
	}
	var in struct {
		TargetServerID string   `json:"target_server_id"`
		Mode           string   `json:"mode"`
		TargetPath     string   `json:"target_path"`
		Paths          []string `json:"paths"`
		Targets        []string `json:"targets"`
		TargetDatabase string   `json:"target_database"`
		Overwrite      bool     `json:"overwrite"`
		DryRun         bool     `json:"dry_run"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	ctx := r.Context()
	if in.TargetServerID == "" {
		in.TargetServerID = rp.ServerID
	}
	if ok, _, _ := a.serverExists(ctx, in.TargetServerID); !ok {
		writeError(w, 400, "target server not found")
		return
	}
	if in.Mode == "" {
		in.Mode = "alternate"
	}
	if in.Mode == "alternate" && in.TargetPath == "" {
		in.TargetPath = "/restore/" + time.Now().UTC().Format("2006-01-02-150405")
	}
	if in.Mode == "original" {
		in.TargetPath = ""
		if !in.Overwrite && !in.DryRun {
			writeError(w, 400, "restoring to original paths requires overwrite confirmation")
			return
		}
	}
	if in.Paths == nil {
		in.Paths = []string{}
	}
	if in.Targets == nil {
		in.Targets = []string{}
	}
	by := "user:" + a.actor(r)
	if in.DryRun {
		op, err := a.queueBackupOp(ctx, in.TargetServerID, "restore.preflight", operations.RestorePreflightParams{
			DestinationID: rp.DestinationID, SnapshotID: rp.SnapshotID, Mode: in.Mode, TargetPath: in.TargetPath,
			Paths: in.Paths, SizeBytes: rp.SizeBytes, Overwrite: in.Overwrite, Kind: restoreKind(rp.Kind)}, by, "")
		if err != nil {
			writeError(w, 400, "invalid restore parameters")
			return
		}
		writeJSON(w, 202, map[string]any{"operation": op, "dry_run": true})
		return
	}
	j := &store.RestoreJob{RecoveryPointID: rp.ID, SourceServerID: rp.ServerID, TargetServerID: in.TargetServerID, DestinationID: rp.DestinationID,
		SnapshotID: rp.SnapshotID, Kind: restoreKind(rp.Kind), Mode: in.Mode, TargetPath: in.TargetPath, Paths: in.Paths, Targets: in.Targets,
		TargetDatabase: in.TargetDatabase, Overwrite: in.Overwrite, Status: "queued", RequestedBy: a.actor(r), ConfirmedBy: a.actor(r)}
	params := operations.RestoreRunParams{DestinationID: j.DestinationID, SnapshotID: j.SnapshotID, Kind: j.Kind, Mode: j.Mode,
		TargetPath: j.TargetPath, Paths: j.Paths, Targets: j.Targets, TargetDatabase: j.TargetDatabase, Overwrite: j.Overwrite}
	params.JobID = "00000000-0000-0000-0000-000000000000"
	if raw, _ := json.Marshal(params); !validParams("restore.run", raw) {
		writeError(w, 400, "invalid restore parameters")
		return
	}
	if err := a.store.CreateRestoreJob(ctx, j); err != nil {
		writeError(w, 500, "database error")
		return
	}
	params.JobID = j.ID
	op, err := a.queueBackupOp(ctx, j.TargetServerID, "restore.run", params, by, "restore:"+j.ID)
	if err != nil {
		_ = a.store.UpdateRestoreJob(ctx, j.ID, "failed", "could not queue", err.Error(), "", 0, 0, 0)
		writeError(w, 500, "could not queue restore")
		return
	}
	_, _ = a.store.StartRestoreJob(ctx, j.ID, op.ID)
	got, _ := a.store.GetRestoreJob(ctx, j.ID)
	writeJSON(w, 202, map[string]any{"job": got, "operation": op})
}

func validParams(typ string, raw json.RawMessage) bool {
	_, _, err := operations.Validate(typ, raw, 0)
	return err == nil
}

func (a *API) triggerRestoreTest(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	rp, ok := a.rpForServer(w, r)
	if !ok {
		return
	}
	t, op, err := a.startRestoreTest(r.Context(), rp, "manual", a.actor(r))
	if err != nil {
		writeError(w, 500, "could not queue restore test")
		return
	}
	writeJSON(w, 202, map[string]any{"test": t, "operation": op})
}

func (a *API) startRestoreTest(ctx context.Context, rp store.RecoveryPoint, trigger, by string) (*store.RestoreTest, store.Operation, error) {
	t := &store.RestoreTest{RecoveryPointID: rp.ID, PolicyID: rp.PolicyID, ServerID: rp.ServerID, DestinationID: rp.DestinationID,
		SnapshotID: rp.SnapshotID, Kind: rp.Kind, Trigger: trigger, Status: "queued", RequestedBy: by,
		BackupAgeSeconds: int64(time.Since(rp.CreatedAt).Seconds())}
	if err := a.store.CreateRestoreTest(ctx, t); err != nil {
		return nil, store.Operation{}, err
	}
	op, err := a.queueBackupOp(ctx, rp.ServerID, "restore.test", operations.RestoreTestParams{TestID: t.ID, DestinationID: rp.DestinationID,
		SnapshotID: rp.SnapshotID, Kind: rp.Kind, SandboxDir: "/tmp/hostkit-restore-test-" + t.ID[:8]}, "user:"+by, "restore-test:"+t.ID)
	if err != nil {
		_ = a.store.UpdateRestoreTest(ctx, t.ID, "failed", false, 0, 0, nil, 0, nil, err.Error())
		return nil, op, err
	}
	_, _ = a.store.StartRestoreTest(ctx, t.ID, op.ID)
	got, _ := a.store.GetRestoreTest(ctx, t.ID)
	return got, op, nil
}

func (a *API) listRestoreJobs(w http.ResponseWriter, r *http.Request) {
	js, err := a.store.ListRestoreJobsFiltered(r.Context(), r.URL.Query().Get("server_id"), r.URL.Query().Get("status"), queryInt(r, "limit", 100))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"jobs": js})
}

func (a *API) getRestoreJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.store.GetRestoreJob(r.Context(), chi.URLParam(r, "jid"))
	if err != nil {
		writeError(w, 404, "restore job not found")
		return
	}
	out := map[string]any{"job": j}
	if j.OperationID != nil {
		if op, err := a.store.GetOperation(r.Context(), j.TargetServerID, *j.OperationID); err == nil {
			out["operation"] = op
		}
	}
	writeJSON(w, 200, out)
}

func (a *API) cancelRestoreJob(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	j, err := a.store.GetRestoreJob(r.Context(), chi.URLParam(r, "jid"))
	if err != nil {
		writeError(w, 404, "restore job not found")
		return
	}
	if err := a.store.CancelRestoreJob(r.Context(), j.ID); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, 409, "restore job already finished")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	if j.OperationID != nil {
		_, _ = a.store.RequestCancel(r.Context(), j.TargetServerID, *j.OperationID, a.actor(r), map[string]any{"restore_job": j.ID}, time.Now().UTC())
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) listRestoreTests(w http.ResponseWriter, r *http.Request) {
	ts, err := a.store.ListRestoreTests(r.Context(), r.URL.Query().Get("server_id"), queryInt(r, "limit", 100))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"tests": ts})
}

func (a *API) listRestoreTestIntervals(w http.ResponseWriter, r *http.Request) {
	rows, err := a.store.DB.QueryContext(r.Context(), `SELECT id::text, restore_test_interval_days FROM backup_policies`)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var d int
		if rows.Scan(&id, &d) == nil {
			out[id] = d
		}
	}
	writeJSON(w, 200, map[string]any{"intervals": out})
}

func (a *API) setRestoreTestInterval(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in struct {
		Days int `json:"days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil || in.Days < 0 || in.Days > 365 {
		writeError(w, 400, "days must be between 0 and 365")
		return
	}
	res, err := a.store.DB.ExecContext(r.Context(), `UPDATE backup_policies SET restore_test_interval_days=$2 WHERE id::text=$1`, chi.URLParam(r, "pid"), in.Days)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 404, "policy not found")
		return
	}
	writeJSON(w, 200, map[string]int{"days": in.Days})
}

// ---------------------------------------------------------------- engine

// restoreEngine tracks restore jobs, restore tests and snapshots against
// their operations, and starts scheduled restore tests.
func (a *API) restoreEngine(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	lastSched := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c, cancel := context.WithTimeout(ctx, 60*time.Second)
		a.monitorRestoreJobs(c)
		a.monitorRestoreTests(c)
		a.monitorSnapshots(c)
		a.expireSnapshots(c)
		if time.Since(lastSched) > 10*time.Minute {
			lastSched = time.Now()
			if _, err := a.store.WithBackupEngineLock(c, func() error { return a.scheduleRestoreTests(c) }); err != nil {
				log.Printf("restore scheduler: %v", err)
			}
		}
		cancel()
	}
}

func resultInt(raw json.RawMessage, k string) int64 {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return 0
	}
	if f, ok := m[k].(float64); ok {
		return int64(f)
	}
	return 0
}

func (a *API) monitorRestoreJobs(ctx context.Context) {
	js, err := a.store.ActiveRestoreJobs(ctx)
	if err != nil {
		return
	}
	for _, j := range js {
		if j.OperationID == nil {
			continue
		}
		op, err := a.store.GetOperation(ctx, j.TargetServerID, *j.OperationID)
		if err != nil {
			continue
		}
		files, bytes := resultInt(op.Result, "files_restored"), resultInt(op.Result, "bytes_restored")
		switch op.Status {
		case "succeeded":
			_ = a.store.UpdateRestoreJob(ctx, j.ID, "succeeded", "restore completed", "", op.OutputSummary, 100, files, bytes)
			_ = a.store.AddBackupNotification(ctx, "", j.TargetServerID, "succeeded", "Restore completed", "Recovery point restored to "+orStr(j.TargetPath, "original paths")+".")
		case "failed", "timed_out":
			_ = a.store.UpdateRestoreJob(ctx, j.ID, "failed", "restore failed", orStr(op.Error, op.Status), op.OutputSummary, op.Progress, files, bytes)
			_ = a.store.AddBackupNotification(ctx, "", j.TargetServerID, "failed", "Restore failed", orStr(op.Error, op.Status))
		case "cancelled":
			_ = a.store.UpdateRestoreJob(ctx, j.ID, "cancelled", "cancelled", "", op.OutputSummary, op.Progress, files, bytes)
		default:
			_ = a.store.UpdateRestoreJob(ctx, j.ID, "running", op.Message, "", "", op.Progress, files, bytes)
		}
	}
}

func orStr(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func (a *API) monitorRestoreTests(ctx context.Context) {
	ts, err := a.store.ActiveRestoreTests(ctx)
	if err != nil {
		return
	}
	for _, t := range ts {
		if t.OperationID == nil {
			continue
		}
		op, err := a.store.GetOperation(ctx, t.ServerID, *t.OperationID)
		if err != nil || !operations.Status(op.Status).Terminal() {
			continue
		}
		dur := 0
		if op.StartedAt != nil && op.CompletedAt != nil {
			dur = int(op.CompletedAt.Sub(*op.StartedAt).Seconds())
		}
		var m map[string]any
		_ = json.Unmarshal(op.Result, &m)
		passed := op.Status == "succeeded" && m["status"] == "passed"
		var dbOK *bool
		if v, ok := m["db_consistent"].(bool); ok {
			dbOK = &v
		}
		status := "failed"
		if passed {
			status = "passed"
		} else if op.Status == "cancelled" {
			status = "cancelled"
		}
		_ = a.store.UpdateRestoreTest(ctx, t.ID, status, passed, resultInt(op.Result, "files_verified"), resultInt(op.Result, "bytes_verified"),
			dbOK, dur, op.Result, op.Error)
		if !passed && status == "failed" {
			_ = a.store.AddBackupNotification(ctx, "", t.ServerID, "failed", "Restore test failed", orStr(op.Error, "integrity verification failed"))
		}
	}
}

func (a *API) monitorSnapshots(ctx context.Context) {
	ss, err := a.store.SnapshotsInFlight(ctx)
	if err != nil {
		return
	}
	for _, s := range ss {
		op, err := a.store.GetOperation(ctx, s.ServerID, *s.OperationID)
		if err != nil || !operations.Status(op.Status).Terminal() {
			continue
		}
		ok := op.Status == "succeeded"
		switch {
		case s.Status == "deleting" && ok:
			_ = a.store.DeleteSnapshot(ctx, s.ID)
		case s.Status == "creating" && !ok:
			_ = a.store.UpdateSnapshotStatus(ctx, s.ID, "failed", 0, "", orStr(op.Error, op.Status))
		case ok:
			var m map[string]any
			_ = json.Unmarshal(op.Result, &m)
			ext, _ := m["external_id"].(string)
			_ = a.store.UpdateSnapshotStatus(ctx, s.ID, "available", resultInt(op.Result, "size_bytes"), ext, "")
		default:
			_ = a.store.UpdateSnapshotStatus(ctx, s.ID, "available", 0, "", s.Status+" failed: "+orStr(op.Error, op.Status))
		}
	}
}

// scheduleRestoreTests starts a restore test for each server of a policy
// whose last test is older than its restore_test_interval_days.
func (a *API) scheduleRestoreTests(ctx context.Context) error {
	rows, err := a.store.DB.QueryContext(ctx, `SELECT id::text, restore_test_interval_days FROM backup_policies WHERE enabled AND restore_test_interval_days > 0`)
	if err != nil {
		return err
	}
	type pol struct {
		id   string
		days int
	}
	var ps []pol
	for rows.Next() {
		var p pol
		if rows.Scan(&p.id, &p.days) == nil {
			ps = append(ps, p)
		}
	}
	rows.Close()
	for _, p := range ps {
		rps, err := a.store.PolicyNeedsRestoreTest(ctx, p.id, p.days)
		if err != nil {
			continue
		}
		for _, rp := range rps {
			if _, _, err := a.startRestoreTest(ctx, rp, "scheduled", "scheduler"); err != nil {
				log.Printf("scheduled restore test for %s: %v", rp.ServerID, err)
			}
		}
	}
	return nil
}

var _ = strconv.Itoa

// expireSnapshots queues deletion of available snapshots whose expires_at has
// passed (snapshot retention).
func (a *API) expireSnapshots(ctx context.Context) {
	rows, err := a.store.DB.QueryContext(ctx, `SELECT id::text, server_id::text, kind, provider, volume, name FROM snapshots
WHERE status='available' AND expires_at IS NOT NULL AND expires_at <= now() ORDER BY expires_at LIMIT 50`)
	if err != nil {
		return
	}
	type exp struct{ id, server, kind, provider, volume, name string }
	var xs []exp
	for rows.Next() {
		var x exp
		if rows.Scan(&x.id, &x.server, &x.kind, &x.provider, &x.volume, &x.name) == nil {
			xs = append(xs, x)
		}
	}
	rows.Close()
	for _, x := range xs {
		op, err := a.queueBackupOp(ctx, x.server, "snapshot.delete", operations.SnapshotParams{SnapshotID: x.id, Kind: x.kind,
			Provider: x.provider, Volume: x.volume, Name: x.name}, "retention:snapshots", "snapshot-expire-"+x.id)
		if err != nil {
			log.Printf("snapshot expiry %s: %v", x.id, err)
			continue
		}
		_ = a.store.SetSnapshotOperation(ctx, x.id, "deleting", op.ID)
	}
}
