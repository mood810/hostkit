package main

// Phase 9 global settings and fleet groups / environments.
//
//	GET    /api/v1/settings/global/{key}
//	PUT    /api/v1/settings/global/{key}
//	GET    /api/v1/fleet/groups            groups with colour + member counts
//	POST   /api/v1/fleet/groups            {name, description, color}
//	DELETE /api/v1/fleet/groups/{id}
//	GET    /api/v1/fleet/placements        every server's group + environment
//	PUT    /api/v1/servers/{id}/group      {group_id|null, environment}
//
// The Phase 6 /server-groups routes (maintenance targeting) stay unchanged;
// the fleet routes operate on the same server_groups table.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

var (
	settingKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	colorPattern      = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

func (a *API) globalSettingsRoutes(r chi.Router) {
	r.Get("/settings/global/{key}", a.getGlobalSetting)
	r.Put("/settings/global/{key}", a.putGlobalSetting)
	r.Get("/fleet/groups", a.listFleetGroups)
	r.Post("/fleet/groups", a.createFleetGroup)
	r.Delete("/fleet/groups/{id}", a.deleteFleetGroup)
	r.Get("/fleet/placements", a.listPlacements)
	r.Put("/servers/{id}/group", a.assignServerGroup)
}

func (a *API) getGlobalSetting(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	if !settingKeyPattern.MatchString(key) {
		writeError(w, 400, "invalid key")
		return
	}
	v, err := a.store.GetGlobalSetting(r.Context(), key)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, 200, map[string]any{})
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	w.Write(v)
}

func (a *API) putGlobalSetting(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	if !settingKeyPattern.MatchString(key) {
		writeError(w, 400, "invalid key")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, 400, "invalid request body")
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		writeError(w, 400, "settings must be a JSON object")
		return
	}
	if msg := validateGlobalSetting(key, obj); msg != "" {
		writeError(w, 400, msg)
		return
	}
	clean, _ := json.Marshal(obj)
	if err := a.store.SetGlobalSetting(r.Context(), key, clean); err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "settings.global.updated", "", map[string]any{"key": key, "value": obj})
	writeJSON(w, 200, obj)
}

// validateGlobalSetting checks known numeric bounds.
func validateGlobalSetting(key string, obj map[string]any) string {
	num := func(name string, min, max float64) string {
		v, ok := obj[name]
		if !ok {
			return ""
		}
		f, ok := v.(float64)
		if !ok || f < min || f > max {
			return name + " is out of range"
		}
		return ""
	}
	switch key {
	case "general":
		if m := num("heartbeat_timeout_sec", 10, 3600); m != "" {
			return m
		}
		return num("telemetry_retention_days", 1, 3650)
	case "security":
		return num("session_timeout_minutes", 5, 43200)
	}
	for _, b := range globalSettingBounds[key] {
		if m := num(b.name, b.min, b.max); m != "" {
			return m
		}
	}
	return ""
}

func (a *API) listFleetGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := a.store.ListServerGroups(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"groups": gs})
}

func (a *API) createFleetGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Color       string `json:"color"`
	}
	if !decodeJSONBody(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		writeError(w, 400, "name is required (max 64 characters)")
		return
	}
	if in.Color != "" && !colorPattern.MatchString(in.Color) {
		writeError(w, 400, "color must be a #rrggbb hex value")
		return
	}
	g, err := a.store.CreateServerGroup(r.Context(), in.Name, strings.TrimSpace(in.Description), in.Color)
	if errors.Is(err, store.ErrDuplicateName) {
		writeError(w, 409, "a group with that name already exists")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 201, g)
}

func (a *API) deleteFleetGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "group")
	if !ok {
		return
	}
	if err := a.store.DeleteServerGroup(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "group not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}

func (a *API) listPlacements(w http.ResponseWriter, r *http.Request) {
	ps, err := a.store.ListServerPlacements(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"placements": ps})
}

func (a *API) assignServerGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := serverParam(w, r)
	if !ok {
		return
	}
	var in struct {
		GroupID     *string `json:"group_id"`
		Environment string  `json:"environment"`
	}
	if !decodeJSONBody(w, r, &in) {
		return
	}
	if in.Environment == "" {
		in.Environment = "production"
	}
	if !store.ValidEnvironment(in.Environment) {
		writeError(w, 400, "environment must be production, staging, development or testing")
		return
	}
	if in.GroupID != nil && *in.GroupID == "" {
		in.GroupID = nil
	}
	if in.GroupID != nil {
		if _, err := uuid.Parse(*in.GroupID); err != nil {
			writeError(w, 400, "invalid group_id")
			return
		}
	}
	if err := a.store.AssignServerGroup(r.Context(), id, in.GroupID, in.Environment); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "server not found")
			return
		}
		if strings.Contains(err.Error(), "foreign key") {
			writeError(w, 400, "group not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "server.placement.updated", id, map[string]any{"group_id": in.GroupID, "environment": in.Environment})
	writeJSON(w, 200, store.ServerPlacement{ServerID: id, GroupID: in.GroupID, Environment: in.Environment})
}

type settingBound struct {
	name     string
	min, max float64
}

// globalSettingBounds are numeric limits for the Phase 9 settings sections.
var globalSettingBounds = map[string][]settingBound{
	"agent_management":     {{"telemetry_interval_seconds", 5, 3600}},
	"monitoring_defaults":  {{"cpu_alert_percent", 1, 100}, {"memory_alert_percent", 1, 100}, {"disk_alert_percent", 1, 100}, {"raw_retention_days", 1, 90}},
	"alert_policies":       {{"escalate_after_minutes", 1, 1440}, {"max_escalation_level", 1, 10}},
	"backup_defaults":      {{"retention_days", 1, 3650}},
	"maintenance_defaults": {{"window_minutes", 5, 1440}},
	"ssh":                  {{"default_port", 1, 65535}, {"session_timeout_minutes", 1, 1440}, {"max_sessions", 1, 50}},
	"operation_policies":   {{"default_timeout_seconds", 10, 86400}, {"max_concurrent_per_server", 1, 20}},
	"audit":                {{"retention_days", 30, 3650}},
}
