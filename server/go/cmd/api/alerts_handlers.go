package main

// Phase 9 alerts surface.
//
//	GET    /api/v1/alerts               ?status=&severity=&server_id=&limit=&offset=
//	GET    /api/v1/alerts/summary
//	POST   /api/v1/alerts/{id}/ack
//	POST   /api/v1/alerts/{id}/resolve
//	GET    /api/v1/alert-rules
//	POST   /api/v1/alert-rules
//	PUT    /api/v1/alert-rules/{id}
//	DELETE /api/v1/alert-rules/{id}

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

func (a *API) alertRoutes(r chi.Router) {
	r.Get("/alerts", a.listAlerts)
	r.Get("/alerts/summary", a.alertSummary)
	r.Post("/alerts/{id}/ack", a.ackAlert)
	r.Post("/alerts/{id}/resolve", a.resolveAlert)
	r.Get("/alert-rules", a.listAlertRules)
	r.Post("/alert-rules", a.saveAlertRule)
	r.Put("/alert-rules/{id}", a.saveAlertRule)
	r.Delete("/alert-rules/{id}", a.deleteAlertRule)
}

var (
	alertMetrics    = map[string]bool{"cpu": true, "memory": true, "disk": true, "agent_offline": true, "backup_failure": true, "restore_failure": true, "maintenance_failure": true, "disk_health": true, "network": true, "service_failure": true, "certificate_expiry": true}
	alertOperators  = map[string]bool{"gt": true, "lt": true, "eq": true}
	alertSeverities = map[string]bool{"critical": true, "warning": true, "info": true}
	alertStatuses   = map[string]bool{"active": true, "acknowledged": true, "resolved": true}
)

func idParam(w http.ResponseWriter, r *http.Request, what string) (string, bool) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, 404, what+" not found")
		return "", false
	}
	return id, true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		writeError(w, 400, "invalid request body")
		return false
	}
	return true
}

func callerName(r *http.Request) string {
	if u := userFromContext(r.Context()); u != nil {
		if u.Email != "" {
			return u.Email
		}
		return u.Username
	}
	return "admin-token"
}

func (a *API) listAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AlertFilter{Status: q.Get("status"), Severity: q.Get("severity"), ServerID: q.Get("server_id")}
	if f.Status != "" && !alertStatuses[f.Status] {
		writeError(w, 400, "invalid status")
		return
	}
	if f.Severity != "" && !alertSeverities[f.Severity] {
		writeError(w, 400, "invalid severity")
		return
	}
	if f.ServerID != "" {
		if _, err := uuid.Parse(f.ServerID); err != nil {
			writeError(w, 400, "invalid server_id")
			return
		}
	}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	alerts, err := a.store.ListAlerts(r.Context(), f)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"alerts": alerts})
}

func (a *API) alertSummary(w http.ResponseWriter, r *http.Request) {
	s, err := a.store.GetAlertSummary(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, s)
}

func (a *API) ackAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "alert")
	if !ok {
		return
	}
	if err := a.store.AcknowledgeAlert(r.Context(), id, callerName(r)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 409, "alert not found or not active")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "acknowledged"})
}

func (a *API) resolveAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "alert")
	if !ok {
		return
	}
	if err := a.store.ResolveAlert(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 409, "alert not found or already resolved")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "resolved"})
}

func (a *API) listAlertRules(w http.ResponseWriter, r *http.Request) {
	rules, err := a.store.ListAlertRules(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

// validateAlertRule normalises and checks a rule, returning an error message.
func validateAlertRule(in *store.AlertRule) string {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		return "name is required (max 120 characters)"
	}
	if !alertMetrics[in.Metric] {
		return "invalid metric"
	}
	if in.Operator == "" {
		in.Operator = "gt"
	}
	if !alertOperators[in.Operator] {
		return "invalid operator"
	}
	if in.Severity == "" {
		in.Severity = "warning"
	}
	if !alertSeverities[in.Severity] {
		return "invalid severity"
	}
	if in.DurationSeconds < 0 || in.DurationSeconds > 86400 {
		return "duration_seconds must be between 0 and 86400"
	}
	switch in.Metric {
	case "cpu", "memory", "disk":
		if in.Threshold < 0 || in.Threshold > 100 {
			return "threshold must be a percentage between 0 and 100"
		}
	case "agent_offline":
		if in.Threshold < 30 {
			return "agent_offline threshold must be at least 30 seconds"
		}
	}
	return ""
}

func (a *API) saveAlertRule(w http.ResponseWriter, r *http.Request) {
	in := store.AlertRule{Enabled: true}
	id := chi.URLParam(r, "id")
	if id != "" {
		if _, err := uuid.Parse(id); err != nil {
			writeError(w, 404, "rule not found")
			return
		}
		// Partial update: start from the stored rule.
		cur, err := a.store.GetAlertRule(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "rule not found")
			return
		} else if err != nil {
			writeError(w, 500, "database error")
			return
		}
		in = cur
	}
	if !decodeJSONBody(w, r, &in) {
		return
	}
	in.ID = id
	if msg := validateAlertRule(&in); msg != "" {
		writeError(w, 400, msg)
		return
	}
	if err := a.store.UpsertAlertRule(r.Context(), &in); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "rule not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	status := 200
	if id == "" {
		status = 201
	}
	writeJSON(w, status, in)
}

func (a *API) deleteAlertRule(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "rule")
	if !ok {
		return
	}
	if err := a.store.DeleteAlertRule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "rule not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}
