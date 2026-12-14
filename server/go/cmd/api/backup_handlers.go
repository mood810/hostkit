package main

// Phase 7: backup API, agent credential release and the backup engine.
//
// Destination credentials and restic repository passwords are sealed with
// AES-256-GCM using BACKUP_CREDENTIAL_KEY (falls back to SSH_CREDENTIAL_KEY).
// They are never returned to the dashboard; the agent fetches them only while
// it runs a backup.* operation that targets that destination.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/backups"
	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/sshbroker"
	"github.com/mood810/hostkit/server/go/internal/store"
)

const (
	adCreds = "backup-destination-credentials"
	adRepo  = "backup-repository-password"
)

var (
	bkSealerOnce sync.Once
	bkSealer     *sshbroker.Sealer
	bkSealerErr  error
	// destTests maps a backup.init operation id to its destination id.
	destTests sync.Map
	// lastRetention is when the retention planner last ran.
	lastRetention time.Time
)

func backupSealer() (*sshbroker.Sealer, error) {
	bkSealerOnce.Do(func() {
		key := os.Getenv("BACKUP_CREDENTIAL_KEY")
		if strings.TrimSpace(key) == "" {
			key = os.Getenv("SSH_CREDENTIAL_KEY")
		}
		bkSealer, bkSealerErr = sshbroker.NewSealer(key)
		if bkSealerErr != nil {
			bkSealerErr = errors.New("BACKUP_CREDENTIAL_KEY is not configured (32 bytes, hex or base64)")
		}
	})
	return bkSealer, bkSealerErr
}

// mayManageBackups: administrators change policies, destinations, locks and run backups.
func mayManageBackups(role string) bool { return role == "admin" || role == "super_admin" }

func (a *API) backupRoutes(r chi.Router) {
	r.Get("/backups/kinds", func(w http.ResponseWriter, r *http.Request) {
		_, err := backupSealer()
		writeJSON(w, 200, map[string]any{"kinds": backups.Kinds, "encryption_configured": err == nil})
	})
	r.Get("/backups/stats", a.backupStats)
	r.Get("/backups/destinations", a.listDestinations)
	r.Post("/backups/destinations", a.saveDestination)
	r.Put("/backups/destinations/{did}", a.saveDestination)
	r.Delete("/backups/destinations/{did}", a.deleteDestination)
	r.Post("/backups/destinations/{did}/test", a.testDestination)
	r.Get("/backups/policies", a.listPolicies)
	r.Post("/backups/policies", a.savePolicy)
	r.Put("/backups/policies/{pid}", a.savePolicy)
	r.Delete("/backups/policies/{pid}", a.deletePolicy)
	r.Post("/backups/policies/{pid}/run", a.runPolicy)
	r.Get("/backups/jobs", a.listBackupJobs)
	r.Get("/backups/jobs/{jid}", a.getBackupJob)
	r.Post("/backups/jobs/{jid}/cancel", a.cancelBackupJob)
	r.Get("/backups/recovery-points", a.listRecoveryPoints)
	r.Post("/backups/recovery-points/{rid}/lock", a.lockRecoveryPoint)
	r.Post("/backups/recovery-points/{rid}/verify", a.verifyRecoveryPoint)
	r.Get("/backups/retention-preview", a.retentionPreview)
	r.Get("/backups/notifications", a.listBackupNotifications)
	r.Post("/backups/notifications/read", func(w http.ResponseWriter, r *http.Request) {
		_ = a.store.ReadBackupNotifications(r.Context())
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	r.Get("/servers/{id}/backups", a.serverBackups)
}

// ---------------------------------------------------------------- stats

func (a *API) backupStats(w http.ResponseWriter, r *http.Request) {
	st, err := a.store.BackupStats(r.Context(), r.URL.Query().Get("server_id"))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"stats": st, "next_scheduled": a.nextScheduled(r.Context(), r.URL.Query().Get("server_id"))})
}

// nextScheduled returns the earliest upcoming policy firing (optionally for one server).
func (a *API) nextScheduled(ctx context.Context, serverID string) *time.Time {
	ps, err := a.store.ListPolicies(ctx)
	if err != nil {
		return nil
	}
	var best *time.Time
	now := time.Now().UTC()
	for _, p := range ps {
		if !p.Enabled {
			continue
		}
		if serverID != "" {
			ts, _ := a.store.ResolveTargets(ctx, p.ServerIDs, p.GroupIDs)
			if !contains(ts, serverID) {
				continue
			}
		}
		if n := nextFire(p, now); !n.IsZero() && (best == nil || n.Before(*best)) {
			t := n
			best = &t
		}
	}
	return best
}

func nextFire(p store.BackupPolicy, now time.Time) time.Time {
	s, err := backups.ParseSchedule(p.Schedule, p.ScheduleTime)
	if err != nil || s.Manual {
		return time.Time{}
	}
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		loc = time.UTC
	}
	return s.Next(now, loc)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- destinations

type destView struct {
	store.BackupDestination
	Secrets map[string]bool `json:"secrets_set"`
}

func (a *API) destView(d store.BackupDestination) destView {
	v := destView{BackupDestination: d, Secrets: map[string]bool{}}
	if s, err := backupSealer(); err == nil && len(d.CredentialsSealed) > 0 {
		if raw, err := s.Open(d.CredentialsSealed, adCreds); err == nil {
			var sec backups.DestSecrets
			if json.Unmarshal(raw, &sec) == nil {
				v.Secrets = backups.Mask(sec)
			}
		}
	}
	return v
}

func (a *API) listDestinations(w http.ResponseWriter, r *http.Request) {
	ds, err := a.store.ListDestinations(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	out := make([]destView, 0, len(ds))
	for _, d := range ds {
		out = append(out, a.destView(d))
	}
	writeJSON(w, 200, map[string]any{"destinations": out})
}

func (a *API) saveDestination(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	sealer, err := backupSealer()
	if err != nil {
		writeError(w, 503, err.Error())
		return
	}
	var in struct {
		Name       string              `json:"name"`
		Kind       string              `json:"kind"`
		Config     backups.DestConfig  `json:"config"`
		Secrets    backups.DestSecrets `json:"secrets"`
		IsDefault  bool                `json:"is_default"`
		ObjectLock bool                `json:"object_lock"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	id := chi.URLParam(r, "did")
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		writeError(w, 422, "name is required (max 120 characters)")
		return
	}
	d := store.BackupDestination{ID: id, Name: in.Name, Kind: in.Kind, IsDefault: in.IsDefault, ObjectLock: in.ObjectLock, CreatedBy: a.actor(r)}
	secrets := in.Secrets
	if id != "" {
		old, err := a.store.GetDestination(r.Context(), id)
		if err != nil {
			writeError(w, 404, "destination not found")
			return
		}
		d.Kind = old.Kind // kind is immutable: the repository format depends on it
		var prev backups.DestSecrets
		if len(old.CredentialsSealed) > 0 {
			if raw, err := sealer.Open(old.CredentialsSealed, adCreds); err == nil {
				_ = json.Unmarshal(raw, &prev)
			}
		}
		secrets = backups.Merge(prev, in.Secrets)
	}
	if err := backups.ValidateDest(d.Kind, &in.Config, secrets, id == ""); err != nil {
		writeError(w, 422, err.Error())
		return
	}
	cfg, _ := json.Marshal(in.Config)
	d.Config = cfg
	raw, _ := json.Marshal(secrets)
	if id == "" || in.Secrets != (backups.DestSecrets{}) {
		if d.CredentialsSealed, err = sealer.Seal(raw, adCreds); err != nil {
			writeError(w, 500, "could not seal credentials")
			return
		}
	}
	if id == "" {
		pw := make([]byte, 32)
		if _, err := rand.Read(pw); err != nil {
			writeError(w, 500, "could not generate repository key")
			return
		}
		if d.RepoPasswordSealed, err = sealer.Seal([]byte(base64.RawURLEncoding.EncodeToString(pw)), adRepo); err != nil {
			writeError(w, 500, "could not seal repository key")
			return
		}
	}
	saved, err := a.store.SaveDestination(r.Context(), d)
	switch {
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "a destination with this name already exists")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "destination not found")
		return
	case err != nil:
		log.Printf("save destination: %v", err)
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, a.destView(saved))
}

func (a *API) deleteDestination(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	err := a.store.DeleteDestination(r.Context(), chi.URLParam(r, "did"))
	switch {
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "destination is still used by a backup policy")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "destination not found")
	case err != nil:
		writeError(w, 500, "database error")
	default:
		writeJSON(w, 200, map[string]bool{"deleted": true})
	}
}

// testDestination asks one server's agent to reach the destination and
// initialise its encrypted repository. The engine records the result.
func (a *API) testDestination(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in struct {
		ServerID string `json:"server_id"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	d, err := a.store.GetDestination(r.Context(), chi.URLParam(r, "did"))
	if err != nil {
		writeError(w, 404, "destination not found")
		return
	}
	ids, err := validUUIDs([]string{in.ServerID})
	if err != nil || len(ids) != 1 {
		writeError(w, 422, "server_id is required: the test runs from that server's agent")
		return
	}
	op, err := a.queueBackupOp(r.Context(), ids[0], "backup.init", operations.BackupRepoParams{DestinationID: d.ID}, "user:"+a.actor(r), "")
	if err != nil {
		writeError(w, 500, "could not queue test: "+err.Error())
		return
	}
	destTests.Store(op.ID, d.ID)
	writeJSON(w, 202, map[string]any{"operation": op})
}

// ---------------------------------------------------------------- policies

type policyInput struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Kind              string   `json:"kind"`
	ServerIDs         []string `json:"server_ids"`
	GroupIDs          []string `json:"group_ids"`
	DestinationIDs    []string `json:"destination_ids"`
	IncludePaths      []string `json:"include_paths"`
	ExcludePaths      []string `json:"exclude_paths"`
	Targets           []string `json:"targets"`
	Schedule          string   `json:"schedule"`
	ScheduleTime      string   `json:"schedule_time"`
	Timezone          string   `json:"timezone"`
	WindowMinutes     int      `json:"window_minutes"`
	MaxConcurrent     int      `json:"max_concurrent"`
	MaxRetries        int      `json:"max_retries"`
	RetryDelayMinutes int      `json:"retry_delay_minutes"`
	BandwidthKbps     int      `json:"bandwidth_kbps"`
	Priority          int      `json:"priority"`
	backups.Retention
	VerifyAfter     bool `json:"verify_after"`
	NotifyOnFailure bool `json:"notify_on_failure"`
	Enabled         bool `json:"enabled"`
}

func (a *API) listPolicies(w http.ResponseWriter, r *http.Request) {
	ps, err := a.store.ListPolicies(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	type view struct {
		store.BackupPolicy
		NextRun *time.Time `json:"next_run,omitempty"`
	}
	out := make([]view, 0, len(ps))
	now := time.Now().UTC()
	for _, p := range ps {
		v := view{BackupPolicy: p}
		if n := nextFire(p, now); !n.IsZero() && p.Enabled {
			v.NextRun = &n
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"policies": out})
}

func (a *API) savePolicy(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in policyInput
	if !decodeBody(w, r, &in) {
		return
	}
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		writeError(w, 422, "unknown timezone")
		return
	}
	srv, err := validUUIDs(in.ServerIDs)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	grp, err := validUUIDs(in.GroupIDs)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	dst, err := validUUIDs(in.DestinationIDs)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	if len(dst) == 0 {
		if ds, err := a.store.ListDestinations(r.Context()); err == nil {
			for _, d := range ds {
				if d.IsDefault {
					dst = []string{d.ID}
				}
			}
		}
	}
	for _, id := range dst {
		if _, err := a.store.GetDestination(r.Context(), id); err != nil {
			writeError(w, 422, "unknown destination "+id)
			return
		}
	}
	vp := backups.Policy{Name: in.Name, Kind: in.Kind, IncludePaths: in.IncludePaths, ExcludePaths: in.ExcludePaths, Targets: in.Targets,
		Schedule: in.Schedule, ScheduleTime: in.ScheduleTime, Timezone: in.Timezone, WindowMinutes: in.WindowMinutes, Retention: in.Retention, DestinationIDs: dst}
	if len(srv) == 0 && len(grp) == 0 {
		writeError(w, 422, "select at least one server or server group")
		return
	}
	if err := vp.Validate(); err != nil {
		writeError(w, 422, err.Error())
		return
	}
	def := func(v, d int) int {
		if v == 0 {
			return d
		}
		return v
	}
	p := store.BackupPolicy{ID: chi.URLParam(r, "pid"), Name: vp.Name, Description: strings.TrimSpace(in.Description), Kind: vp.Kind,
		ServerIDs: srv, GroupIDs: grp, DestinationIDs: dst, IncludePaths: vp.IncludePaths, ExcludePaths: vp.ExcludePaths, Targets: vp.Targets,
		Schedule: vp.Schedule, ScheduleTime: vp.ScheduleTime, Timezone: vp.Timezone, WindowMinutes: vp.WindowMinutes,
		MaxConcurrent: def(in.MaxConcurrent, 2), MaxRetries: in.MaxRetries, RetryDelayMinutes: def(in.RetryDelayMinutes, 15),
		BandwidthKbps: in.BandwidthKbps, Priority: def(in.Priority, 5),
		KeepLast: in.Last, KeepHourly: in.Hourly, KeepDaily: in.Daily, KeepWeekly: in.Weekly, KeepMonthly: in.Monthly, KeepYearly: in.Yearly,
		VerifyAfter: in.VerifyAfter, NotifyOnFailure: in.NotifyOnFailure, Enabled: in.Enabled, CreatedBy: a.actor(r)}
	saved, err := a.store.SavePolicy(r.Context(), p)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "policy not found")
		return
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "a policy with this name already exists")
		return
	case err != nil:
		log.Printf("save policy: %v", err)
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, saved)
}

func (a *API) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	if err := a.store.DeletePolicy(r.Context(), chi.URLParam(r, "pid")); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "policy not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

// runPolicy queues manual jobs for every (or one) target server.
func (a *API) runPolicy(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in struct {
		ServerID string `json:"server_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in)
	p, err := a.store.GetPolicy(r.Context(), chi.URLParam(r, "pid"))
	if err != nil {
		writeError(w, 404, "policy not found")
		return
	}
	jobs, err := a.enqueuePolicy(r.Context(), p, "manual", a.actor(r), in.ServerID)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	writeJSON(w, 202, map[string]any{"jobs": jobs})
}

func (a *API) enqueuePolicy(ctx context.Context, p store.BackupPolicy, trigger, by, onlyServer string) ([]store.BackupJob, error) {
	targets, err := a.store.ResolveTargets(ctx, p.ServerIDs, p.GroupIDs)
	if err != nil {
		return nil, err
	}
	if onlyServer != "" {
		if !contains(targets, onlyServer) {
			return nil, errors.New("server is not covered by this policy")
		}
		targets = []string{onlyServer}
	}
	if len(targets) == 0 {
		return nil, errors.New("policy has no target servers")
	}
	if len(p.DestinationIDs) == 0 {
		return nil, errors.New("policy has no destination")
	}
	out := []store.BackupJob{}
	for _, srv := range targets {
		// One job per destination: extra destinations are independent copies.
		for _, dst := range p.DestinationIDs {
			if busy, _ := a.store.HasPendingJob(ctx, p.ID, srv, dst); busy {
				continue
			}
			j, err := a.store.CreateBackupJob(ctx, store.NewBackupJob{PolicyID: p.ID, ServerID: srv, DestinationID: dst, Kind: p.Kind,
				Trigger: trigger, RequestedBy: by, Priority: p.Priority})
			if err != nil {
				return out, err
			}
			out = append(out, j)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- jobs & recovery points

func queryInt(r *http.Request, k string, def int) int {
	if n, err := strconv.Atoi(r.URL.Query().Get(k)); err == nil && n > 0 && n <= 1000 {
		return n
	}
	return def
}

func (a *API) listBackupJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	js, err := a.store.ListBackupJobs(r.Context(), store.JobFilter{ServerID: q.Get("server_id"), PolicyID: q.Get("policy_id"), Status: q.Get("status"), Limit: queryInt(r, "limit", 100)})
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"jobs": js})
}

func (a *API) getBackupJob(w http.ResponseWriter, r *http.Request) {
	j, err := a.store.GetBackupJob(r.Context(), chi.URLParam(r, "jid"))
	if err != nil {
		writeError(w, 404, "job not found")
		return
	}
	out := map[string]any{"job": j}
	if j.OperationID != nil {
		if op, err := a.store.GetOperation(r.Context(), j.ServerID, *j.OperationID); err == nil {
			out["operation"] = op
		}
	}
	if j.VerifyOperationID != nil {
		if op, err := a.store.GetOperation(r.Context(), j.ServerID, *j.VerifyOperationID); err == nil {
			out["verify_operation"] = op
		}
	}
	writeJSON(w, 200, out)
}

func (a *API) cancelBackupJob(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	j, err := a.store.CancelBackupJob(r.Context(), chi.URLParam(r, "jid"), a.actor(r))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "job not found")
		return
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "job already finished")
		return
	case err != nil:
		writeError(w, 500, "database error")
		return
	}
	// Re-read: a verification may have been queued between the read and the cancel.
	if cur, err := a.store.GetBackupJob(r.Context(), j.ID); err == nil {
		j = cur
	}
	// restic writes snapshots atomically, so stopping mid-upload leaves no
	// partial snapshot; unreferenced data is removed by the next prune.
	for _, op := range []*string{j.OperationID, j.VerifyOperationID} {
		if op != nil {
			_, _ = a.store.RequestCancel(r.Context(), j.ServerID, *op, a.actor(r), map[string]any{"backup_job": j.ID}, time.Now().UTC())
		}
	}
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

func (a *API) listRecoveryPoints(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ps, err := a.store.ListRecoveryPoints(r.Context(), store.RPFilter{ServerID: q.Get("server_id"), DestinationID: q.Get("destination_id"),
		PolicyID: q.Get("policy_id"), IncludePruned: q.Get("include_pruned") == "true", Limit: queryInt(r, "limit", 200)})
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"recovery_points": ps})
}

func (a *API) lockRecoveryPoint(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var in struct {
		Locked bool   `json:"locked"`
		Reason string `json:"reason"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	if in.Locked && strings.TrimSpace(in.Reason) == "" {
		writeError(w, 422, "a reason is required to lock a recovery point")
		return
	}
	p, err := a.store.LockRecoveryPoint(r.Context(), chi.URLParam(r, "rid"), in.Locked, strings.TrimSpace(in.Reason), a.actor(r))
	switch {
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "this recovery point is already being deleted by retention and can no longer be locked")
		return
	case err != nil:
		writeError(w, 404, "recovery point not found")
		return
	}
	writeJSON(w, 200, p)
}

func (a *API) verifyRecoveryPoint(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	p, err := a.store.GetRecoveryPoint(r.Context(), chi.URLParam(r, "rid"))
	if err != nil || p.Status != "available" {
		writeError(w, 404, "recovery point not found")
		return
	}
	op, err := a.queueBackupOp(r.Context(), p.ServerID, "backup.check", operations.BackupRepoParams{DestinationID: p.DestinationID, SnapshotID: p.SnapshotID, ReadDataPercent: 10}, "user:"+a.actor(r), "")
	if err != nil {
		writeError(w, 500, "could not queue verification")
		return
	}
	if err := a.store.StartRecoveryPointCheck(r.Context(), p.ID, op.ID); err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 202, map[string]any{"operation": op})
}

// retentionPreview shows which recovery points are protected and which are
// eligible for deletion under the policy's retention rules.
func (a *API) retentionPreview(w http.ResponseWriter, r *http.Request) {
	p, err := a.store.GetPolicy(r.Context(), r.URL.Query().Get("policy_id"))
	if err != nil {
		writeError(w, 404, "policy not found")
		return
	}
	rps, err := a.store.ListRecoveryPoints(r.Context(), store.RPFilter{PolicyID: p.ID, Limit: 1000})
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	keep := map[string]string{}
	del := []string{}
	for _, grp := range groupPoints(rps) {
		plan := backups.PlanRetention(toPoints(grp), retentionOf(p), loc(p.Timezone))
		for k, v := range plan.Keep {
			keep[k] = v
		}
		del = append(del, plan.Delete...)
	}
	writeJSON(w, 200, map[string]any{"keep": keep, "delete": del})
}

func (a *API) listBackupNotifications(w http.ResponseWriter, r *http.Request) {
	ns, err := a.store.ListBackupNotifications(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"notifications": ns})
}

func (a *API) serverBackups(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	st, err := a.store.BackupStats(ctx, id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	jobs, _ := a.store.ListBackupJobs(ctx, store.JobFilter{ServerID: id, Limit: 50})
	rps, _ := a.store.ListRecoveryPoints(ctx, store.RPFilter{ServerID: id, Limit: 200})
	ps, _ := a.store.ListPolicies(ctx)
	mine := []store.BackupPolicy{}
	for _, p := range ps {
		if ts, err := a.store.ResolveTargets(ctx, p.ServerIDs, p.GroupIDs); err == nil && contains(ts, id) {
			mine = append(mine, p)
		}
	}
	writeJSON(w, 200, map[string]any{"stats": st, "jobs": jobs, "recovery_points": rps, "policies": mine, "next_scheduled": a.nextScheduled(ctx, id)})
}

// ---------------------------------------------------------------- agent credentials

// agentBackupCredentials releases the repository location, password and
// provider credentials to the agent of a server that is currently running a
// backup operation for that destination. Nothing is logged.
func (a *API) agentBackupCredentials(w http.ResponseWriter, r *http.Request) {
	serverID, ok := a.agentAuth(w, r)
	if !ok {
		return
	}
	var in struct {
		JobID         string `json:"job_id"`
		DestinationID string `json:"destination_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	ctx := r.Context()
	destID := in.DestinationID
	// repoServer is the server whose repository is opened. For cross-server
	// restores it is the source server, not the requesting (target) agent.
	repoServer := serverID
	if in.JobID != "" {
		if j, err := a.store.GetBackupJob(ctx, in.JobID); err == nil {
			if j.ServerID != serverID || (j.Status != "running" && j.Status != "verifying") {
				writeError(w, 403, "no running backup job for this server")
				return
			}
			destID = j.DestinationID
		} else if rj, err := a.store.GetRestoreJob(ctx, in.JobID); err == nil {
			if rj.TargetServerID != serverID || rj.Status != "running" {
				writeError(w, 403, "no running restore job for this server")
				return
			}
			destID, repoServer = rj.DestinationID, rj.SourceServerID
		} else {
			writeError(w, 403, "no running job for this server")
			return
		}
	} else {
		var n int
		err := a.store.DB.QueryRowContext(ctx, `SELECT count(*) FROM operation_jobs WHERE server_id=$1 AND (type LIKE 'backup.%' OR type LIKE 'restore.%')
AND status IN ('pending','running') AND params->>'destination_id'=$2`, serverID, destID).Scan(&n)
		if err != nil || n == 0 {
			writeError(w, 403, "no running backup or restore operation for this destination")
			return
		}
		// Restore tests run on the source server; preflights carry the job id.
	}
	d, err := a.store.GetDestination(ctx, destID)
	if err != nil {
		writeError(w, 404, "destination not found")
		return
	}
	sealer, err := backupSealer()
	if err != nil {
		writeError(w, 503, err.Error())
		return
	}
	pw, err := sealer.Open(d.RepoPasswordSealed, adRepo)
	if err != nil {
		writeError(w, 500, "repository key cannot be decrypted (wrong BACKUP_CREDENTIAL_KEY?)")
		return
	}
	var sec backups.DestSecrets
	if len(d.CredentialsSealed) > 0 {
		raw, err := sealer.Open(d.CredentialsSealed, adCreds)
		if err != nil {
			writeError(w, 500, "credentials cannot be decrypted")
			return
		}
		_ = json.Unmarshal(raw, &sec)
	}
	var cfg backups.DestConfig
	_ = json.Unmarshal(d.Config, &cfg)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{
		"repository": backups.Repository(d.Kind, cfg, repoServer), "password": string(pw), "env": backups.Env(d.Kind, cfg, sec),
		"google_credentials_json": sec.GoogleCredsJSON, "sftp_private_key": sec.SFTPPrivateKey, "sftp_known_hosts": sec.SFTPKnownHosts,
		"host_tag": serverID,
	})
}

// ---------------------------------------------------------------- engine

func (a *API) queueBackupOp(ctx context.Context, serverID, typ string, params any, by, key string) (store.Operation, error) {
	def, ok := operations.Lookup(typ)
	if !ok {
		return store.Operation{}, errors.New("operation not allowlisted")
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return store.Operation{}, err
	}
	op, _, err := a.store.CreateOperation(ctx, store.NewOperation{ServerID: serverID, Type: typ, Params: raw, Timeout: def.DefaultTimeout,
		RequestedBy: by, IdempotencyKey: key, QueueTTL: 30 * time.Minute, AuditMeta: map[string]any{"phase": "backups"}}, time.Now().UTC())
	return op, err
}

// backupEngine runs the scheduler/dispatcher/monitor loop. It may run in
// several processes (API replicas, worker): each tick takes a database
// advisory lock so only one process acts at a time.
func (a *API) backupEngine(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c, cancel := context.WithTimeout(ctx, 90*time.Second)
		if _, err := a.store.WithBackupEngineLock(c, func() error { return a.backupTick(c, time.Now().UTC()) }); err != nil {
			log.Printf("backup engine: %v", err)
		}
		// Destination tests are tracked in this process's memory only.
		a.monitorDestTests(c)
		cancel()
	}
}

func (a *API) backupTick(ctx context.Context, now time.Time) error {
	ps, err := a.store.ListPolicies(ctx)
	if err != nil {
		return err
	}
	byID := map[string]store.BackupPolicy{}
	for _, p := range ps {
		byID[p.ID] = p
		if !p.Enabled {
			continue
		}
		s, err := backups.ParseSchedule(p.Schedule, p.ScheduleTime)
		if err != nil || s.Manual {
			continue
		}
		last := p.CreatedAt
		if p.LastScheduledAt != nil {
			last = *p.LastScheduledAt
		}
		fired, due := s.Due(last, now, loc(p.Timezone), time.Duration(p.WindowMinutes)*time.Minute)
		if fired.IsZero() || !fired.After(last) {
			continue
		}
		if due {
			if _, err := a.enqueuePolicy(ctx, p, "scheduled", "scheduler", ""); err != nil {
				_ = a.store.AddBackupNotification(ctx, "", "", "failed", "Scheduled backup not started: "+p.Name, err.Error())
			}
		} else {
			_ = a.store.AddBackupNotification(ctx, "", "", "failed", "Backup window missed: "+p.Name, "The scheduled run at "+fired.Format(time.RFC3339)+" was outside its backup window and was skipped.")
		}
		_ = a.store.MarkPolicyScheduled(ctx, p.ID, fired)
	}
	a.dispatchJobs(ctx, now, byID)
	a.monitorJobs(ctx, now, byID)
	a.monitorPruning(ctx)
	a.monitorPointChecks(ctx)
	if now.Sub(lastRetention) > time.Hour {
		lastRetention = now
		a.enforceRetention(ctx, ps)
	}
	return nil
}

func (a *API) dispatchJobs(ctx context.Context, now time.Time, byID map[string]store.BackupPolicy) {
	jobs, err := a.store.DueBackupJobs(ctx, now, 50)
	if err != nil {
		return
	}
	for _, j := range jobs {
		var p store.BackupPolicy
		if j.PolicyID != nil {
			var ok bool
			if p, ok = byID[*j.PolicyID]; !ok {
				_, _ = a.store.FinishBackupJob(ctx, j.ID, "queued", "failed", "", "policy was deleted", nil)
				continue
			}
			if n, _ := a.store.CountActiveForPolicy(ctx, p.ID); n >= p.MaxConcurrent {
				continue
			}
		}
		params := runParams(j, p)
		op, err := a.queueBackupOp(ctx, j.ServerID, "backup.run", params, "backup:"+p.Name, "backup-"+j.ID+"-"+strconv.Itoa(j.Attempt))
		if err != nil {
			_, _ = a.store.FinishBackupJob(ctx, j.ID, "queued", "failed", "", "could not queue operation: "+err.Error(), nil)
			continue
		}
		if ok, err := a.store.StartBackupJob(ctx, j.ID, op.ID); err == nil && !ok {
			// Cancelled between listing and dispatch: stop the operation.
			_, _ = a.store.RequestCancel(ctx, j.ServerID, op.ID, "backup-engine", map[string]any{"backup_job": j.ID}, now)
		}
	}
}

func runParams(j store.BackupJob, p store.BackupPolicy) operations.BackupRunParams {
	rp := operations.BackupRunParams{JobID: j.ID, Kind: j.Kind, Paths: p.IncludePaths, Excludes: p.ExcludePaths, Targets: p.Targets,
		BandwidthKbps: p.BandwidthKbps, Tags: []string{"hostkit", "kind-" + strings.ReplaceAll(j.Kind, "_", "-")}}
	switch j.Kind {
	case "full":
		rp.Paths = []string{"/"}
		rp.Excludes = append(append([]string{}, backups.FullExcludes...), p.ExcludePaths...)
	case "config":
		rp.Paths = append(append([]string{}, backups.ConfigPaths...), p.IncludePaths...)
	}
	if rp.Paths == nil {
		rp.Paths = []string{}
	}
	if rp.Excludes == nil {
		rp.Excludes = []string{}
	}
	if rp.Targets == nil {
		rp.Targets = []string{}
	}
	return rp
}

// runResult is what the agent reports for backup.run.
type runResult struct {
	Snapshots []struct {
		SnapshotID     string   `json:"snapshot_id"`
		Paths          []string `json:"paths"`
		FilesNew       int64    `json:"files_new"`
		FilesTotal     int64    `json:"files_total"`
		BytesAdded     int64    `json:"bytes_added"`
		BytesProcessed int64    `json:"bytes_processed"`
	} `json:"snapshots"`
}

func (a *API) monitorJobs(ctx context.Context, now time.Time, byID map[string]store.BackupPolicy) {
	jobs, err := a.store.ActiveBackupJobs(ctx)
	if err != nil {
		return
	}
	for _, j := range jobs {
		var p store.BackupPolicy
		if j.PolicyID != nil {
			p = byID[*j.PolicyID]
		}
		opID := j.OperationID
		if j.Status == "verifying" {
			opID = j.VerifyOperationID
		}
		if opID == nil {
			continue
		}
		op, err := a.store.GetOperation(ctx, j.ServerID, *opID)
		if err != nil {
			continue
		}
		st := operations.Status(op.Status)
		if !st.Terminal() {
			if j.Status == "running" && op.Progress != j.Progress {
				_ = a.store.UpdateBackupJobProgress(ctx, j.ID, op.Progress*9/10, op.Message)
			}
			continue
		}
		if j.Status == "verifying" {
			ok := st == operations.Succeeded
			v := "integrity_ok"
			if !ok {
				v = "failed"
			}
			if ok {
				if done, _ := a.store.FinishBackupJob(ctx, j.ID, "verifying", "succeeded", "backup uploaded and integrity verified", "", nil); done {
					_ = a.store.AddBackupNotification(ctx, j.ID, j.ServerID, "succeeded", "Backup verified: "+p.Name, "")
				}
			} else {
				if done, _ := a.store.FinishBackupJob(ctx, j.ID, "verifying", "failed", "integrity check failed", op.Error, nil); done {
					_ = a.store.AddBackupNotification(ctx, j.ID, j.ServerID, "verify_failed", "Backup integrity check failed: "+p.Name, op.Error)
				}
			}
			// The check covers the whole repository: record it on every
			// snapshot this job produced (one per database / volume).
			_ = a.store.SetJobRecoveryPointsVerification(ctx, j.ID, v)
			continue
		}
		if st != operations.Succeeded {
			a.failJob(ctx, j, p, now, fmt.Sprintf("%s: %s", op.Status, op.Error))
			continue
		}
		var res runResult
		_ = json.Unmarshal(op.Result, &res)
		if len(res.Snapshots) == 0 {
			a.failJob(ctx, j, p, now, "agent reported no snapshot")
			continue
		}
		var total store.JobStats
		for _, s := range res.Snapshots {
			_, _ = a.store.CreateRecoveryPoint(ctx, store.RecoveryPoint{JobID: &j.ID, PolicyID: j.PolicyID, ServerID: j.ServerID, DestinationID: j.DestinationID,
				SnapshotID: s.SnapshotID, Kind: j.Kind, Paths: s.Paths, SizeBytes: s.BytesProcessed, AddedBytes: s.BytesAdded, FileCount: s.FilesTotal})
			total.SnapshotID = s.SnapshotID
			total.FilesNew += s.FilesNew
			total.FilesTotal += s.FilesTotal
			total.BytesAdded += s.BytesAdded
			total.BytesProc += s.BytesProcessed
		}
		_ = a.store.RefreshDestinationUsage(ctx, j.DestinationID)
		if p.VerifyAfter {
			vop, err := a.queueBackupOp(ctx, j.ServerID, "backup.check", operations.BackupRepoParams{JobID: j.ID, DestinationID: j.DestinationID, ReadDataPercent: 5}, "backup:verify", "verify-"+j.ID)
			if err == nil {
				ok, _ := a.store.VerifyBackupJob(ctx, j.ID, vop.ID, total)
				if !ok {
					// Job was cancelled meanwhile: do not leave the check running.
					_, _ = a.store.RequestCancel(ctx, j.ServerID, vop.ID, "backup-engine", map[string]any{"backup_job": j.ID}, now)
				}
				continue
			}
		}
		_, _ = a.store.FinishBackupJob(ctx, j.ID, "running", "succeeded", "backup uploaded (not yet verified)", "", &total)
	}
}

func (a *API) failJob(ctx context.Context, j store.BackupJob, p store.BackupPolicy, now time.Time, msg string) {
	if done, err := a.store.FinishBackupJob(ctx, j.ID, j.Status, "failed", "", msg, nil); err != nil || !done {
		return // cancelled or finished elsewhere: no retry, no notification
	}
	if j.PolicyID != nil && j.Attempt <= p.MaxRetries {
		at := now.Add(time.Duration(p.RetryDelayMinutes) * time.Minute)
		_, _ = a.store.CreateBackupJob(ctx, store.NewBackupJob{PolicyID: *j.PolicyID, ServerID: j.ServerID, DestinationID: j.DestinationID, Kind: j.Kind,
			Trigger: "retry", RequestedBy: "retry", Priority: j.Priority, Attempt: j.Attempt + 1, RetryAfter: &at})
		msg += fmt.Sprintf(" (retry %d/%d at %s)", j.Attempt, p.MaxRetries, at.Format(time.RFC3339))
	}
	if p.NotifyOnFailure || j.PolicyID == nil {
		_ = a.store.AddBackupNotification(ctx, j.ID, j.ServerID, "failed", "Backup failed: "+p.Name, msg)
	}
}

func (a *API) monitorPruning(ctx context.Context) {
	_ = a.store.ReleaseStalePruneClaims(ctx, 15*time.Minute)
	ops, err := a.store.PruningOperations(ctx)
	if err != nil {
		return
	}
	for opID, srv := range ops {
		op, err := a.store.GetOperation(ctx, srv, opID)
		if err != nil || !operations.Status(op.Status).Terminal() {
			continue
		}
		ok := operations.Status(op.Status) == operations.Succeeded
		_ = a.store.FinishPruning(ctx, opID, ok)
		if !ok {
			_ = a.store.AddBackupNotification(ctx, "", srv, "retention", "Retention pruning failed", op.Error)
		}
	}
}

// monitorPointChecks records the outcome of on-demand "Verify" checks on the
// recovery point each was started for.
func (a *API) monitorPointChecks(ctx context.Context) {
	cs, err := a.store.RecoveryPointChecks(ctx)
	if err != nil {
		return
	}
	for _, c := range cs {
		op, err := a.store.GetOperation(ctx, c.ServerID, c.OperationID)
		if errors.Is(err, store.ErrNotFound) {
			_ = a.store.FinishRecoveryPointCheck(ctx, c.PointID, c.OperationID, "")
			continue
		}
		if err != nil {
			continue
		}
		if v, done := pointCheckOutcome(operations.Status(op.Status)); done {
			_ = a.store.FinishRecoveryPointCheck(ctx, c.PointID, c.OperationID, v)
		}
	}
}

// pointCheckOutcome maps a check operation status to a verification value.
// Cancelled or timed-out checks proved nothing, so they leave it unchanged ("").
func pointCheckOutcome(st operations.Status) (v string, done bool) {
	switch st {
	case operations.Succeeded:
		return "integrity_ok", true
	case operations.Failed:
		return "failed", true
	case operations.Cancelled, operations.TimedOut:
		return "", true
	}
	return "", false
}

func (a *API) monitorDestTests(ctx context.Context) {
	destTests.Range(func(k, v any) bool {
		opID, destID := k.(string), v.(string)
		var srv string
		if err := a.store.DB.QueryRowContext(ctx, `SELECT server_id::text FROM operation_jobs WHERE id=$1`, opID).Scan(&srv); err != nil {
			destTests.Delete(k)
			return true
		}
		op, err := a.store.GetOperation(ctx, srv, opID)
		if err != nil || !operations.Status(op.Status).Terminal() {
			return true
		}
		destTests.Delete(k)
		if operations.Status(op.Status) == operations.Succeeded {
			_ = a.store.SetDestinationStatus(ctx, destID, "ok", "")
		} else {
			_ = a.store.SetDestinationStatus(ctx, destID, "error", op.Error)
			_ = a.store.AddBackupNotification(ctx, "", srv, "destination_error", "Backup destination test failed", op.Error)
		}
		return true
	})
}

// enforceRetention plans expiry per (policy, server, destination) and queues
// one backup.forget per group. Locked points and the newest verified point
// are never selected (see backups.PlanRetention).
func (a *API) enforceRetention(ctx context.Context, ps []store.BackupPolicy) {
	for _, p := range ps {
		rps, err := a.store.ListRecoveryPoints(ctx, store.RPFilter{PolicyID: p.ID, Limit: 1000})
		if err != nil {
			continue
		}
		for _, grp := range groupPoints(rps) {
			plan := backups.PlanRetention(toPoints(grp), retentionOf(p), loc(p.Timezone))
			if len(plan.Delete) == 0 {
				continue
			}
			del := map[string]bool{}
			for _, id := range plan.Delete {
				del[id] = true
			}
			var ids []string
			for _, rp := range grp {
				if del[rp.ID] && !rp.Locked {
					ids = append(ids, rp.ID)
				}
			}
			// The agent accepts at most 500 snapshots per forget; expire the
			// oldest batch now and the rest on the next retention pass.
			if len(ids) > 500 {
				ids = ids[:500]
			}
			if len(ids) == 0 {
				continue
			}
			// Claim first, atomically: points locked since they were listed
			// are skipped, and once claimed they can no longer be locked. Only
			// claimed snapshots are sent to the agent.
			claim, err := a.store.ClaimForPruning(ctx, ids)
			if err != nil || len(claim.IDs) == 0 {
				continue
			}
			op, err := a.queueBackupOp(ctx, grp[0].ServerID, "backup.forget", operations.BackupForgetParams{DestinationID: grp[0].DestinationID, SnapshotIDs: claim.SnapshotIDs, Prune: true}, "retention:"+p.Name, "")
			if err != nil {
				_ = a.store.ReleasePruneClaim(ctx, claim.IDs)
				continue
			}
			if err := a.store.AttachPruneOperation(ctx, claim.IDs, op.ID); err != nil {
				_, _ = a.store.RequestCancel(ctx, grp[0].ServerID, op.ID, "backup-engine", map[string]any{"retention": p.ID}, time.Now().UTC())
				_ = a.store.ReleasePruneClaim(ctx, claim.IDs)
			}
		}
	}
}

func groupPoints(rps []store.RecoveryPoint) map[string][]store.RecoveryPoint {
	out := map[string][]store.RecoveryPoint{}
	for _, rp := range rps {
		if rp.Status != "available" {
			continue
		}
		k := rp.ServerID + "/" + rp.DestinationID
		out[k] = append(out[k], rp)
	}
	return out
}

func toPoints(rps []store.RecoveryPoint) []backups.Point {
	out := make([]backups.Point, 0, len(rps))
	for _, rp := range rps {
		out = append(out, backups.Point{ID: rp.ID, Time: rp.CreatedAt, Locked: rp.Locked,
			Verified: rp.Verification == "integrity_ok" || rp.Verification == "restore_tested"})
	}
	return out
}

func retentionOf(p store.BackupPolicy) backups.Retention {
	return backups.Retention{Last: p.KeepLast, Hourly: p.KeepHourly, Daily: p.KeepDaily, Weekly: p.KeepWeekly, Monthly: p.KeepMonthly, Yearly: p.KeepYearly}
}

func loc(tz string) *time.Location {
	if l, err := time.LoadLocation(tz); err == nil {
		return l
	}
	return time.UTC
}
