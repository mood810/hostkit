package main

// Phase 5 HTTP surface: per-server settings, server removal and the
// reboot/shutdown lifecycle.
//
//	GET    /api/v1/servers/{id}/settings
//	PUT    /api/v1/servers/{id}/settings
//	DELETE /api/v1/servers/{id}
//	GET    /api/v1/servers/{id}/power
//	POST   /api/v1/servers/{id}/power          {action:"reboot"|"shutdown", delay_seconds, reason, confirm}
//	POST   /api/v1/servers/{id}/power/cancel
//
// A reboot is only reported "completed" once the agent has disconnected and
// reconnected with a newer boot time and a fresh heartbeat (see trackReboots).

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

var tagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$`)

func (a *API) settingsRoutes(r chi.Router) {
	r.Get("/servers/{id}/settings", a.getSettings)
	r.Put("/servers/{id}/settings", a.putSettings)
	r.Delete("/servers/{id}", a.deleteServer)
	r.Get("/servers/{id}/power", a.listPower)
	r.Post("/servers/{id}/power", a.requestPower)
	r.Post("/servers/{id}/power/cancel", a.cancelPower)
	a.notificationRoutes(r)
}

func serverParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, 404, "server not found")
		return "", false
	}
	return id, true
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	s, err := a.store.GetServerSettings(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "server not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, s)
}

// ValidateSettings normalises and checks operator input.
func ValidateSettings(in *store.ServerSettings) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return errors.New("name must be 1-100 characters")
	}
	switch in.Environment {
	case "production", "staging", "development":
	default:
		return errors.New("environment must be production, staging or development")
	}
	if len(in.Description) > 500 || len(in.Notes) > 5000 {
		return errors.New("description (500) or notes (5000) too long")
	}
	if in.TelemetryIntervalSeconds < 5 || in.TelemetryIntervalSeconds > 3600 {
		return errors.New("telemetry interval must be 5-3600 seconds")
	}
	switch in.AgentLogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("invalid agent log level")
	}
	for _, p := range []int{in.CPUAlertPercent, in.MemoryAlertPercent, in.DiskAlertPercent} {
		if p < 1 || p > 100 {
			return errors.New("alert thresholds must be 1-100")
		}
	}
	if len(in.Tags) > 20 {
		return errors.New("at most 20 tags")
	}
	seen := map[string]bool{}
	tags := []string{}
	for _, t := range in.Tags {
		t = strings.TrimSpace(t)
		if !tagPattern.MatchString(t) {
			return errors.New("invalid tag " + t)
		}
		if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	in.Tags = tags
	return validateProfile(in)
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	prev, err := a.store.GetServerSettings(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "server not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	var in store.ServerSettings
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON payload")
		return
	}
	in.ServerID = id
	if err := ValidateSettings(&in); err != nil {
		writeError(w, 422, err.Error())
		return
	}
	changed := []string{}
	add := func(c bool, f string) {
		if c {
			changed = append(changed, f)
		}
	}
	add(prev.Name != in.Name, "name")
	add(strings.Join(prev.Tags, ",") != strings.Join(in.Tags, ","), "tags")
	add(prev.Environment != in.Environment, "environment")
	add(prev.Description != in.Description, "description")
	add(prev.Notes != in.Notes, "notes")
	add(prev.TelemetryIntervalSeconds != in.TelemetryIntervalSeconds, "telemetry_interval_seconds")
	add(prev.AgentLogLevel != in.AgentLogLevel, "agent_log_level")
	add(prev.Hostname != in.Hostname || prev.Purpose != in.Purpose || prev.ServerGroup != in.ServerGroup ||
		prev.Provider != in.Provider || prev.Location != in.Location || prev.Timezone != in.Timezone, "profile")
	add(strings.Join(prev.ExtraIPs, ",") != strings.Join(in.ExtraIPs, ","), "extra_ips")
	add(strings.Join(prev.FileRoots, ",") != strings.Join(in.FileRoots, ","), "file_roots")
	add(strings.Join(prev.Restrictions, ",") != strings.Join(in.Restrictions, ","), "restrictions")
	add(prev.MaintenanceWindow != in.MaintenanceWindow || prev.BackupPreference != in.BackupPreference, "maintenance")
	add(prev.CPUAlertPercent != in.CPUAlertPercent || prev.MemoryAlertPercent != in.MemoryAlertPercent || prev.DiskAlertPercent != in.DiskAlertPercent, "alert_thresholds")
	out, err := a.store.UpdateServerSettings(r.Context(), in, a.actor(r), changed)
	if err != nil {
		writeError(w, 500, "could not save settings")
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	var body struct {
		ConfirmName string `json:"confirm_name"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	s, err := a.store.GetServerSettings(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "server not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	if strings.TrimSpace(body.ConfirmName) != s.Name {
		writeError(w, 422, "confirm_name must match the server name")
		return
	}
	if err := a.store.DeleteServer(r.Context(), id, a.actor(r), s.Name); err != nil {
		writeError(w, 500, "could not remove server")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (a *API) listPower(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	ev, err := a.store.ListRebootEvents(r.Context(), id, 20)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"events": ev, "server_time": time.Now().UTC()})
}

func (a *API) requestPower(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Action       string `json:"action"`
		DelaySeconds int    `json:"delay_seconds"`
		Reason       string `json:"reason"`
		Confirm      bool   `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON payload")
		return
	}
	if in.Action != "reboot" && in.Action != "shutdown" {
		writeError(w, 422, "action must be reboot or shutdown")
		return
	}
	if !in.Confirm {
		writeError(w, 428, "confirmation required")
		return
	}
	if strings.TrimSpace(in.Reason) == "" {
		writeError(w, 422, "a reason is required")
		return
	}
	active, _ := a.store.ListRebootEvents(r.Context(), id, 5)
	for _, e := range active {
		if e.Status == "pending" || e.Status == "rebooting" || e.Status == "verifying" {
			writeError(w, 409, "a power operation is already in progress for this server")
			return
		}
	}
	live, err := a.store.GetServerLiveness(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "server not found")
		return
	}
	params, _ := json.Marshal(map[string]any{"delay_seconds": in.DelaySeconds, "reason": in.Reason})
	op, code, err := a.enqueueOp(r, id, createOperationInput{Type: "system." + in.Action, Params: params, Confirm: true}, "", 1)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	var sched *time.Time
	if in.DelaySeconds > 0 {
		t := time.Now().UTC().Add(time.Duration(in.DelaySeconds) * time.Second)
		sched = &t
	}
	opID := op.ID
	ev, err := a.store.CreateRebootEvent(r.Context(), store.RebootEvent{ServerID: id, Type: in.Action, Reason: in.Reason, InitiatedBy: a.actor(r),
		OperationID: &opID, DelaySeconds: in.DelaySeconds, Message: "dispatched to agent", BootTimeBefore: live.BootTime, ScheduledFor: sched})
	if err != nil {
		writeError(w, 500, "could not record power event")
		return
	}
	writeJSON(w, 202, map[string]any{"event": ev, "operation": op})
}

func (a *API) cancelPower(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	evs, err := a.store.ListRebootEvents(r.Context(), id, 5)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	var target *store.RebootEvent
	for i := range evs {
		if evs[i].Status == "pending" && evs[i].OfflineAt == nil {
			target = &evs[i]
			break
		}
	}
	if target == nil {
		writeError(w, 409, "no scheduled power operation can be cancelled")
		return
	}
	op, code, err := a.enqueueOp(r, id, createOperationInput{Type: "system.cancel_shutdown", Params: json.RawMessage(`{}`)}, "", 1)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	now := time.Now().UTC()
	target.Status, target.Phase, target.Message, target.CompletedAt = "cancelled", "cancelled", "cancelled by "+a.actor(r), &now
	_ = a.store.UpdateRebootEvent(r.Context(), *target)
	writeJSON(w, 200, map[string]any{"event": target, "operation": op})
}

// rebootTimeout bounds how long a reboot may take before it is failed.
const rebootTimeout = 20 * time.Minute

// AdvanceReboot computes the next lifecycle state from heartbeat facts. It is
// pure so it can be unit tested.
func AdvanceReboot(e store.RebootEvent, live store.ServerLiveness, opStatus string, now time.Time) (store.RebootEvent, bool) {
	orig := e
	interval := time.Duration(live.Interval) * time.Second
	if interval <= 0 {
		interval = 15 * time.Second
	}
	start := e.CreatedAt
	if e.ScheduledFor != nil {
		start = *e.ScheduledFor
	}
	if opStatus == "failed" || opStatus == "timed_out" || opStatus == "cancelled" {
		if e.OfflineAt == nil {
			e.Status, e.Phase, e.Message, e.CompletedAt = "failed", "failed", "agent reported the power command "+opStatus, &now
			return e, true
		}
	}
	if e.Status == "pending" && opStatus == "succeeded" {
		e.Status, e.Phase, e.Message = "rebooting", "disconnecting", "command accepted; waiting for the server to go offline"
		if e.ScheduledFor != nil && now.Before(*e.ScheduledFor) {
			e.Phase, e.Message = "scheduled", "scheduled; waiting for the scheduled time"
		}
	}
	silent := live.LastSeen == nil || now.Sub(*live.LastSeen) > 3*interval
	newBoot := live.BootTime != nil && (e.BootTimeBefore == nil || live.BootTime.After(e.BootTimeBefore.Add(5*time.Second)))
	if e.Status == "rebooting" && e.OfflineAt == nil && (silent || newBoot) && !now.Before(start) {
		t := now
		e.OfflineAt = &t
		if e.Type == "shutdown" {
			e.Status, e.Phase, e.Message, e.CompletedAt = "completed", "powered_off", "server stopped reporting after shutdown", &t
			return e, true
		}
		e.Phase, e.Message = "offline", "server is offline; waiting for it to come back"
	}
	if e.Type == "reboot" && e.OfflineAt != nil && newBoot && live.LastSeen != nil && live.LastSeen.After(*e.OfflineAt) {
		if e.ReconnectedAt == nil {
			t := now
			e.ReconnectedAt, e.BootTimeAfter = &t, live.BootTime
			e.Status, e.Phase, e.Message = "verifying", "reconnected", "agent reconnected with a new boot time; verifying health"
		} else if now.Sub(*e.ReconnectedAt) >= interval && now.Sub(*live.LastSeen) <= 2*interval {
			e.Status, e.Phase, e.Message, e.CompletedAt = "completed", "healthy", "reboot verified: new boot time and fresh heartbeats", &now
		}
	}
	if e.CompletedAt == nil && now.Sub(start) > rebootTimeout+time.Duration(e.DelaySeconds)*0 {
		e.Status, e.Phase, e.CompletedAt = "failed", "failed", &now
		e.Message = "server did not complete the reboot within 20 minutes"
		if e.Type == "shutdown" {
			e.Message = "server kept reporting after the shutdown deadline"
		}
	}
	changed := e.Status != orig.Status || e.Phase != orig.Phase
	return e, changed
}

// trackReboots runs in the background and advances active power events.
func (a *API) trackReboots(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		evs, err := a.store.ActiveRebootEvents(ctx)
		if err != nil {
			continue
		}
		for _, e := range evs {
			live, err := a.store.GetServerLiveness(ctx, e.ServerID)
			if err != nil {
				continue
			}
			st, _ := a.store.LatestOperationAfter(ctx, e.ServerID, "system."+e.Type, e.CreatedAt.Add(-time.Second))
			next, changed := AdvanceReboot(e, live, st, time.Now().UTC())
			if changed {
				if err := a.store.UpdateRebootEvent(ctx, next); err != nil {
					log.Printf("reboot tracker %s: %v", e.ID, err)
				}
			}
		}
	}
}
