package main

// Phase 6: scheduled maintenance API and execution engine.
//
// Windows describe a (recurring) plan; the engine (maintenanceEngine) expands
// occurrences, sends reminders, starts a run when an occurrence begins and
// drives each server's steps sequentially through allowlisted operations.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/maintenance"
	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/store"
)

func (a *API) maintenanceRoutes(r chi.Router) {
	r.Get("/maintenance/kinds", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"kinds": maintenance.Kinds()})
	})
	r.Get("/maintenance/windows", a.listWindows)
	r.Post("/maintenance/windows", a.saveWindow)
	r.Post("/maintenance/preview", a.previewWindow)
	r.Get("/maintenance/windows/{wid}", a.getWindow)
	r.Put("/maintenance/windows/{wid}", a.saveWindow)
	r.Post("/maintenance/windows/{wid}/cancel", a.cancelWindow)
	r.Delete("/maintenance/windows/{wid}", a.deleteWindow)
	r.Get("/maintenance/runs", a.listRuns)
	r.Get("/maintenance/runs/{rid}", a.getRun)
	r.Post("/maintenance/runs/{rid}/abort", a.abortRun)
	r.Get("/maintenance/calendar", a.maintenanceCalendar)
	r.Get("/maintenance/notifications", a.listMaintNotifications)
	r.Post("/maintenance/notifications/read", a.readMaintNotifications)
	r.Get("/server-groups", a.listGroups)
	r.Post("/server-groups", a.saveGroup)
	r.Put("/server-groups/{gid}", a.saveGroup)
	r.Delete("/server-groups/{gid}", a.deleteGroup)
	r.Get("/servers/{id}/maintenance", a.serverMaintenance)
}

func validUUIDs(ids []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		u, err := uuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, fmt.Errorf("invalid id %q", id)
		}
		if s := u.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) > maintenance.MaxTargets {
		return nil, fmt.Errorf("at most %d targets", maintenance.MaxTargets)
	}
	return out, nil
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, 400, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// ---------------------------------------------------------------- groups

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := a.store.ListGroups(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"groups": gs})
}

func (a *API) saveGroup(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	var in struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		ServerIDs   []string `json:"server_ids"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 100 {
		writeError(w, 422, "name must be 1-100 characters")
		return
	}
	ids, err := validUUIDs(in.ServerIDs)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	g, err := a.store.SaveGroup(r.Context(), store.ServerGroup{ID: chi.URLParam(r, "gid"), Name: in.Name, Description: strings.TrimSpace(in.Description), ServerIDs: ids})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "group not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "a group with this name already exists")
	case err != nil:
		writeError(w, 500, "database error")
	default:
		a.audit(r, "server_group.saved", "", map[string]any{"group_id": g.ID, "name": g.Name, "servers": len(g.ServerIDs)})
		writeJSON(w, 200, g)
	}
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	id := chi.URLParam(r, "gid")
	if err := a.store.DeleteGroup(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "group not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "server_group.deleted", "", map[string]any{"group_id": id})
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

// ---------------------------------------------------------------- windows

type windowInput struct {
	Title               string             `json:"title"`
	Description         string             `json:"description"`
	Procedure           string             `json:"procedure"`
	Timezone            string             `json:"timezone"`
	Start               string             `json:"start"` // local wall clock YYYY-MM-DDTHH:MM
	End                 string             `json:"end"`
	Recurrence          string             `json:"recurrence"`
	Until               string             `json:"until"`
	ServerIDs           []string           `json:"server_ids"`
	GroupIDs            []string           `json:"group_ids"`
	Responsible         []string           `json:"responsible"`
	Steps               []maintenance.Step `json:"steps"`
	SuppressAlerts      *bool              `json:"suppress_alerts"`
	NotifyBeforeMinutes *int               `json:"notify_before_minutes"`
	Confirm             bool               `json:"confirm"`
}

// buildWindow validates input; status 0 means ok.
func buildWindow(in windowInput) (store.MaintenanceWindow, int, string) {
	var w store.MaintenanceWindow
	w.Title = strings.TrimSpace(in.Title)
	if w.Title == "" || len([]rune(w.Title)) > maintenance.MaxTitle {
		return w, 422, "title must be 1-200 characters"
	}
	if len(in.Description) > maintenance.MaxText || len(in.Procedure) > maintenance.MaxText {
		return w, 422, "description and procedure must be at most 8000 characters"
	}
	w.Description, w.Procedure = in.Description, in.Procedure
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	w.Timezone = in.Timezone
	var err error
	if w.StartsAt, err = maintenance.ParseLocal(in.Start, in.Timezone); err != nil {
		return w, 422, err.Error()
	}
	if w.EndsAt, err = maintenance.ParseLocal(in.End, in.Timezone); err != nil {
		return w, 422, err.Error()
	}
	if in.Recurrence == "" {
		in.Recurrence = maintenance.None
	}
	w.Recurrence = in.Recurrence
	if in.Until != "" {
		u, err := maintenance.ParseLocal(in.Until, in.Timezone)
		if err != nil {
			return w, 422, err.Error()
		}
		w.RecurrenceUntil = &u
	}
	sched := maintenance.Window{Start: w.StartsAt, End: w.EndsAt, Timezone: w.Timezone, Recurrence: w.Recurrence, Until: w.RecurrenceUntil}
	if err := sched.Validate(); err != nil {
		return w, 422, err.Error()
	}
	if w.ServerIDs, err = validUUIDs(in.ServerIDs); err != nil {
		return w, 422, err.Error()
	}
	if w.GroupIDs, err = validUUIDs(in.GroupIDs); err != nil {
		return w, 422, err.Error()
	}
	if len(w.ServerIDs)+len(w.GroupIDs) == 0 {
		return w, 422, "select at least one server or group"
	}
	w.Responsible = []string{}
	for _, p := range in.Responsible {
		if p = strings.TrimSpace(p); p != "" && len(p) <= 255 {
			w.Responsible = append(w.Responsible, p)
		}
	}
	defs, err := maintenance.Definitions(in.Steps, w.Title)
	if err != nil {
		return w, 422, err.Error()
	}
	destructive := false
	for _, d := range defs {
		destructive = destructive || d.Destructive
	}
	if destructive && !in.Confirm {
		return w, 428, "this plan contains destructive steps; resend with confirm=true"
	}
	w.Steps, _ = json.Marshal(in.Steps)
	w.SuppressAlerts = in.SuppressAlerts == nil || *in.SuppressAlerts
	w.NotifyBeforeMinutes = 60
	if in.NotifyBeforeMinutes != nil {
		if *in.NotifyBeforeMinutes < 0 || *in.NotifyBeforeMinutes > 10080 {
			return w, 422, "notify_before_minutes must be between 0 and 10080"
		}
		w.NotifyBeforeMinutes = *in.NotifyBeforeMinutes
	}
	return w, 0, ""
}

func schedOf(w store.MaintenanceWindow) maintenance.Window {
	return maintenance.Window{Start: w.StartsAt, End: w.EndsAt, Timezone: w.Timezone, Recurrence: w.Recurrence, Until: w.RecurrenceUntil}
}

func (a *API) listWindows(w http.ResponseWriter, r *http.Request) {
	ws, err := a.store.ListWindows(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	now := time.Now().UTC()
	type item struct {
		store.MaintenanceWindow
		Next *maintenance.Occurrence `json:"next_occurrence,omitempty"`
	}
	out := make([]item, 0, len(ws))
	for _, x := range ws {
		it := item{MaintenanceWindow: x}
		if x.Status == "scheduled" {
			if occ := schedOf(x).Occurrences(now, now.AddDate(2, 0, 0), 1); len(occ) > 0 {
				it.Next = &occ[0]
			}
		}
		out = append(out, it)
	}
	writeJSON(w, 200, map[string]any{"windows": out, "server_time": now})
}

func (a *API) getWindow(w http.ResponseWriter, r *http.Request) {
	x, err := a.store.GetWindow(r.Context(), chi.URLParam(r, "wid"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "maintenance window not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	now := time.Now().UTC()
	targets, _ := a.store.ResolveTargets(r.Context(), x.ServerIDs, x.GroupIDs)
	runs, _ := a.store.ListRuns(r.Context(), store.RunFilter{WindowID: x.ID, Limit: 50})
	writeJSON(w, 200, map[string]any{"window": x, "targets": targets, "runs": runs,
		"upcoming": schedOf(x).Occurrences(now, now.AddDate(1, 0, 0), 10)})
}

func (a *API) previewWindow(w http.ResponseWriter, r *http.Request) {
	var in windowInput
	if !decodeBody(w, r, &in) {
		return
	}
	in.Confirm = true
	x, code, msg := buildWindow(in)
	if code != 0 {
		writeError(w, code, msg)
		return
	}
	now := time.Now().UTC()
	targets, _ := a.store.ResolveTargets(r.Context(), x.ServerIDs, x.GroupIDs)
	var plan []maintenance.Action
	for _, s := range in.Steps {
		acts, _ := s.Expand(x.Title)
		plan = append(plan, acts...)
	}
	writeJSON(w, 200, map[string]any{"occurrences": schedOf(x).Occurrences(now, now.AddDate(1, 0, 0), 10), "targets": targets, "actions": plan})
}

func (a *API) saveWindow(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	var in windowInput
	if !decodeBody(w, r, &in) {
		return
	}
	x, code, msg := buildWindow(in)
	if code != 0 {
		writeError(w, code, msg)
		return
	}
	x.ID = chi.URLParam(r, "wid")
	x.CreatedBy = a.actor(r)
	kind := "scheduled"
	if x.ID != "" {
		kind = "updated"
	}
	saved, err := a.store.SaveWindow(r.Context(), x)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "maintenance window not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "maintenance.window."+kind, "", map[string]any{"window_id": saved.ID, "title": saved.Title})
	_ = a.store.Notify(r.Context(), store.MaintenanceNotification{WindowID: saved.ID, Kind: kind, Recipients: saved.Responsible,
		Title: "Maintenance " + kind + ": " + saved.Title,
		Message: fmt.Sprintf("Starts %s (%s), recurrence %s.", saved.StartsAt.Format(time.RFC3339), saved.Timezone, saved.Recurrence)})
	writeJSON(w, 200, saved)
}

func (a *API) cancelWindow(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	id := chi.URLParam(r, "wid")
	x, err := a.store.GetWindow(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "maintenance window not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	if err := a.store.SetWindowStatus(r.Context(), id, "cancelled"); err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "maintenance.window.cancelled", "", map[string]any{"window_id": id})
	_ = a.store.Notify(r.Context(), store.MaintenanceNotification{WindowID: id, Kind: "cancelled", Recipients: x.Responsible, Title: "Maintenance cancelled: " + x.Title})
	writeJSON(w, 200, map[string]string{"status": "cancelled"})
}

func (a *API) deleteWindow(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	id := chi.URLParam(r, "wid")
	if runs, _ := a.store.ListRuns(r.Context(), store.RunFilter{WindowID: id, Status: "running", Limit: 1}); len(runs) > 0 {
		writeError(w, 409, "abort the running maintenance before deleting this window")
		return
	}
	if err := a.store.DeleteWindow(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "maintenance window not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "maintenance.window.deleted", "", map[string]any{"window_id": id})
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

// ---------------------------------------------------------------- runs

func (a *API) listRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	runs, err := a.store.ListRuns(r.Context(), store.RunFilter{WindowID: q.Get("window_id"), ServerID: q.Get("server_id"), Status: q.Get("status"), Limit: limit})
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"runs": runs})
}

func (a *API) getRun(w http.ResponseWriter, r *http.Request) {
	run, err := a.store.GetRun(r.Context(), chi.URLParam(r, "rid"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "run not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	steps, err := a.store.RunSteps(r.Context(), run.ID)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"run": run, "steps": steps})
}

func (a *API) abortRun(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageMaintenance) {
		return
	}
	run, err := a.store.GetRun(r.Context(), chi.URLParam(r, "rid"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "run not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	if run.Status != "running" {
		writeError(w, 409, "run already finished")
		return
	}
	now := time.Now().UTC()
	steps, _ := a.store.RunSteps(r.Context(), run.ID)
	for _, s := range steps {
		if s.OperationID != nil && (s.Status == "running") {
			_, _ = a.store.RequestCancel(r.Context(), s.ServerID, *s.OperationID, a.actor(r), map[string]any{"maintenance_run": run.ID}, now)
		}
	}
	_ = a.store.SkipRemaining(r.Context(), run.ID, "", "aborted by "+a.actor(r), now)
	_ = a.store.FinishRun(r.Context(), run.ID, "cancelled", "aborted by "+a.actor(r), now)
	rid := run.ID
	_ = a.store.Notify(r.Context(), store.MaintenanceNotification{WindowID: run.WindowID, RunID: &rid, Kind: "cancelled", Title: "Maintenance aborted: " + run.WindowTitle})
	a.audit(r, "maintenance.run.aborted", "", map[string]any{"run_id": run.ID})
	writeJSON(w, 200, map[string]string{"status": "cancelled"})
}

func (a *API) maintenanceCalendar(w http.ResponseWriter, r *http.Request) {
	from, err1 := time.Parse(time.RFC3339, r.URL.Query().Get("from"))
	to, err2 := time.Parse(time.RFC3339, r.URL.Query().Get("to"))
	if err1 != nil || err2 != nil || !to.After(from) || to.Sub(from) > 400*24*time.Hour {
		writeError(w, 400, "from and to must be RFC 3339 times at most 400 days apart")
		return
	}
	ws, err := a.store.ListWindows(r.Context(), "scheduled")
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	type ev struct {
		WindowID string    `json:"window_id"`
		Title    string    `json:"title"`
		Start    time.Time `json:"start"`
		End      time.Time `json:"end"`
	}
	out := []ev{}
	for _, x := range ws {
		for _, o := range schedOf(x).Occurrences(from, to, 500) {
			out = append(out, ev{x.ID, x.Title, o.Start, o.End})
		}
	}
	writeJSON(w, 200, map[string]any{"events": out})
}

func (a *API) listMaintNotifications(w http.ResponseWriter, r *http.Request) {
	ns, err := a.store.ListNotifications(r.Context(), r.URL.Query().Get("unread") == "true", 100)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"notifications": ns})
}

func (a *API) readMaintNotifications(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if !decodeBody(w, r, &in) {
		return
	}
	ids, err := validUUIDs(in.IDs)
	if err != nil {
		writeError(w, 422, err.Error())
		return
	}
	if err := a.store.MarkNotificationsRead(r.Context(), ids); err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) serverMaintenance(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	active, err := a.store.ActiveMaintenance(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	history, _ := a.store.ListRuns(r.Context(), store.RunFilter{ServerID: id, Limit: 50})
	ws, _ := a.store.ListWindows(r.Context(), "scheduled")
	now := time.Now().UTC()
	type up struct {
		WindowID string                 `json:"window_id"`
		Title    string                 `json:"title"`
		Next     maintenance.Occurrence `json:"next"`
	}
	upcoming := []up{}
	for _, x := range ws {
		targets, _ := a.store.ResolveTargets(r.Context(), x.ServerIDs, x.GroupIDs)
		for _, t := range targets {
			if t == id {
				if occ := schedOf(x).Occurrences(now, now.AddDate(1, 0, 0), 1); len(occ) > 0 {
					upcoming = append(upcoming, up{x.ID, x.Title, occ[0]})
				}
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"in_maintenance": len(active) > 0, "active": active, "upcoming": upcoming, "history": history})
}

// ---------------------------------------------------------------- engine

// maintenanceEngine ticks every 15 s. Safe across replicas: run creation is
// unique per occurrence and step transitions are idempotent enough for the
// rare overlap (operations carry an idempotency key per step).
func (a *API) maintenanceEngine(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c, cancel := context.WithTimeout(ctx, time.Minute)
		if err := a.maintenanceTick(c, time.Now().UTC()); err != nil {
			log.Printf("maintenance engine: %v", err)
		}
		cancel()
	}
}

func (a *API) maintenanceTick(ctx context.Context, now time.Time) error {
	ws, err := a.store.ListWindows(ctx, "scheduled")
	if err != nil {
		return err
	}
	for _, w := range ws {
		sched := schedOf(w)
		lead := time.Duration(w.NotifyBeforeMinutes) * time.Minute
		for _, o := range sched.Occurrences(now.Add(-time.Minute), now.Add(lead+time.Minute), 3) {
			start := o.Start
			if w.NotifyBeforeMinutes > 0 && now.Before(o.Start) && !now.Before(o.Start.Add(-lead)) {
				_ = a.store.Notify(ctx, store.MaintenanceNotification{WindowID: w.ID, OccurrenceStart: &start, Kind: "reminder", Recipients: w.Responsible,
					Title: "Upcoming maintenance: " + w.Title, Message: "Starts at " + o.Start.Format(time.RFC3339)})
			}
			if !now.Before(o.Start) && now.Before(o.End) {
				a.startRun(ctx, w, o, now)
			}
		}
	}
	runs, err := a.store.ListRuns(ctx, store.RunFilter{Status: "running", Limit: 200})
	if err != nil {
		return err
	}
	for _, r := range runs {
		a.advanceRun(ctx, r, now)
	}
	return nil
}

func (a *API) startRun(ctx context.Context, w store.MaintenanceWindow, o maintenance.Occurrence, now time.Time) {
	var steps []maintenance.Step
	if err := json.Unmarshal(w.Steps, &steps); err != nil {
		return
	}
	targets, err := a.store.ResolveTargets(ctx, w.ServerIDs, w.GroupIDs)
	if err != nil {
		return
	}
	var planned []store.NewRunStep
	for _, srv := range targets {
		for _, s := range steps {
			acts, err := s.Expand(w.Title)
			if err != nil {
				continue
			}
			for _, act := range acts {
				planned = append(planned, store.NewRunStep{ServerID: srv, Kind: s.Kind + verifySuffix(act.Verify), Label: act.Label, OperationType: act.Type, Params: act.Params})
			}
		}
	}
	id, created, err := a.store.StartRun(ctx, w, o.Start, o.End, targets, planned)
	if err != nil || !created {
		return
	}
	start := o.Start
	_ = a.store.Notify(ctx, store.MaintenanceNotification{WindowID: w.ID, RunID: &id, OccurrenceStart: &start, Kind: "started", Recipients: w.Responsible,
		Title: "Maintenance started: " + w.Title, Message: fmt.Sprintf("%d servers, %d actions", len(targets), len(planned))})
	if len(planned) == 0 {
		_ = a.store.FinishRun(ctx, id, "completed", "no servers matched", now)
	}
}

func verifySuffix(v string) string {
	if v == "" {
		return ""
	}
	return ":" + v
}

func (a *API) advanceRun(ctx context.Context, run store.MaintenanceRun, now time.Time) {
	steps, err := a.store.RunSteps(ctx, run.ID)
	if err != nil {
		return
	}
	overdue := now.After(run.OccurrenceEnd.Add(15 * time.Minute))
	byServer := map[string][]store.RunStep{}
	order := []string{}
	for _, s := range steps {
		if _, ok := byServer[s.ServerID]; !ok {
			order = append(order, s.ServerID)
		}
		byServer[s.ServerID] = append(byServer[s.ServerID], s)
	}
	for _, srv := range order {
		for _, s := range byServer[srv] {
			if s.Status == "succeeded" || s.Status == "skipped" {
				continue
			}
			if s.Status == "failed" {
				break
			}
			if overdue {
				_ = a.store.UpdateStep(ctx, s.ID, "failed", "maintenance window ended before this step finished", nil, now)
				_ = a.store.SkipRemaining(ctx, run.ID, srv, "skipped after a failed step", now)
				break
			}
			a.advanceStep(ctx, run, s, now)
			break // one active step per server
		}
	}
	steps, err = a.store.RunSteps(ctx, run.ID)
	if err != nil {
		return
	}
	failed, open := 0, 0
	for _, s := range steps {
		switch s.Status {
		case "failed":
			failed++
		case "pending", "running", "verifying":
			open++
		}
	}
	if open > 0 {
		return
	}
	status, kind := "completed", "completed"
	msg := fmt.Sprintf("%d actions finished", len(steps))
	if failed > 0 {
		status, kind = "failed", "failed"
		msg = fmt.Sprintf("%d of %d actions failed", failed, len(steps))
	}
	_ = a.store.FinishRun(ctx, run.ID, status, msg, now)
	rid, start := run.ID, run.OccurrenceStart
	w, _ := a.store.GetWindow(ctx, run.WindowID)
	_ = a.store.Notify(ctx, store.MaintenanceNotification{WindowID: run.WindowID, RunID: &rid, OccurrenceStart: &start, Kind: kind, Recipients: w.Responsible,
		Title: "Maintenance " + status + ": " + run.WindowTitle, Message: msg})
}

func (a *API) advanceStep(ctx context.Context, run store.MaintenanceRun, s store.RunStep, now time.Time) {
	verify := ""
	if i := strings.LastIndex(s.Kind, ":"); i >= 0 {
		verify = s.Kind[i+1:]
	}
	fail := func(msg string) {
		_ = a.store.UpdateStep(ctx, s.ID, "failed", msg, nil, now)
		_ = a.store.SkipRemaining(ctx, run.ID, s.ServerID, "skipped after a failed step", now)
	}
	if s.OperationType == "backup.policy" {
		a.advanceBackupStep(ctx, s, fail, now)
		return
	}
	switch s.Status {
	case "pending":
		def, ok := operations.Lookup(s.OperationType)
		if !ok {
			fail("operation type is no longer allowlisted")
			return
		}
		msg := "queued"
		if verify == "reboot" {
			if l, err := a.store.GetServerLiveness(ctx, s.ServerID); err == nil && l.BootTime != nil {
				msg = "boot:" + l.BootTime.UTC().Format(time.RFC3339)
			}
		}
		op, _, err := a.store.CreateOperation(ctx, store.NewOperation{ServerID: s.ServerID, Type: s.OperationType, Params: s.Params,
			Timeout: def.DefaultTimeout, RequestedBy: "maintenance:" + run.WindowTitle, IdempotencyKey: "maint-" + s.ID,
			QueueTTL: 10 * time.Minute, AuditMeta: map[string]any{"maintenance_run": run.ID, "maintenance_step": s.ID}}, now)
		if err != nil {
			fail("could not queue operation: " + err.Error())
			return
		}
		_ = a.store.UpdateStep(ctx, s.ID, "running", msg, &op.ID, now)
	case "running":
		if s.OperationID == nil {
			fail("missing operation")
			return
		}
		op, err := a.store.GetOperation(ctx, s.ServerID, *s.OperationID)
		if err != nil {
			return
		}
		st := operations.Status(op.Status)
		if !st.Terminal() {
			return
		}
		if st != operations.Succeeded {
			fail(fmt.Sprintf("operation %s: %s", op.Status, op.Error))
			return
		}
		if verify == "" {
			_ = a.store.UpdateStep(ctx, s.ID, "succeeded", trimMsg(op.OutputSummary), nil, now)
			return
		}
		_ = a.store.UpdateStep(ctx, s.ID, "verifying", s.Message, nil, now)
	case "verifying":
		l, err := a.store.GetServerLiveness(ctx, s.ServerID)
		if err != nil {
			return
		}
		fresh := l.LastSeen != nil && now.Sub(*l.LastSeen) < 2*time.Minute
		switch verify {
		case "health":
			if fresh {
				_ = a.store.UpdateStep(ctx, s.ID, "succeeded", "agent answered and server is online", nil, now)
			} else if s.StartedAt != nil && now.Sub(*s.StartedAt) > 10*time.Minute {
				fail("server did not report online")
			}
		case "reboot":
			before := strings.TrimPrefix(s.Message, "boot:")
			bt, _ := time.Parse(time.RFC3339, before)
			if fresh && l.BootTime != nil && l.BootTime.After(bt.Add(30*time.Second)) && l.LastSeen.After(l.BootTime.UTC()) {
				_ = a.store.UpdateStep(ctx, s.ID, "succeeded", "rebooted; agent reconnected with boot time "+l.BootTime.UTC().Format(time.RFC3339), nil, now)
			} else if s.StartedAt != nil && now.Sub(*s.StartedAt) > 30*time.Minute {
				fail("server did not come back with a new boot time within 30 minutes")
			}
		default:
			_ = a.store.UpdateStep(ctx, s.ID, "succeeded", "", nil, now)
		}
	}
}

func trimMsg(s string) string {
	if len(s) > 500 {
		return s[:500] + "…"
	}
	return s
}

// mayManageMaintenance: administrators schedule and abort maintenance.
func mayManageMaintenance(role string) bool { return role == "admin" || role == "super_admin" }

// advanceBackupStep runs a Phase 7 backup policy for one server inside a
// maintenance run and succeeds only once every job finished successfully.
func (a *API) advanceBackupStep(ctx context.Context, s store.RunStep, fail func(string), now time.Time) {
	switch s.Status {
	case "pending":
		var p struct {
			PolicyID string `json:"policy_id"`
		}
		_ = json.Unmarshal(s.Params, &p)
		pol, err := a.store.GetPolicy(ctx, p.PolicyID)
		if err != nil {
			fail("backup policy not found")
			return
		}
		jobs, err := a.enqueuePolicy(ctx, pol, "maintenance", "maintenance", s.ServerID)
		if err != nil || len(jobs) == 0 {
			fail("could not queue backup: server is not targeted by the policy or " + fmt.Sprint(err))
			return
		}
		ids := make([]string, 0, len(jobs))
		for _, j := range jobs {
			ids = append(ids, j.ID)
		}
		_ = a.store.UpdateStep(ctx, s.ID, "running", "jobs:"+strings.Join(ids, ","), nil, now)
	case "running", "verifying":
		ids := strings.Split(strings.TrimPrefix(s.Message, "jobs:"), ",")
		for _, id := range ids {
			j, err := a.store.GetBackupJob(ctx, id)
			if err != nil {
				fail("backup job disappeared")
				return
			}
			switch j.Status {
			case "succeeded":
			case "failed", "cancelled":
				fail("backup " + j.Status + ": " + j.Error)
				return
			default:
				if s.StartedAt != nil && now.Sub(*s.StartedAt) > 24*time.Hour {
					fail("backup did not finish within 24 hours")
				}
				return
			}
		}
		_ = a.store.UpdateStep(ctx, s.ID, "succeeded", "backup completed", nil, now)
	}
}
