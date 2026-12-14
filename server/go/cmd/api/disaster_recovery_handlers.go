package main

// Phase 8: disaster recovery hub, recovery plans and runbook runs.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/store"
)

func (a *API) disasterRecoveryRoutes(r chi.Router) {
	r.Get("/disaster-recovery/hub", a.drHub)
	r.Get("/disaster-recovery/plans", a.drListPlans)
	r.Post("/disaster-recovery/plans", a.drSavePlan)
	r.Get("/disaster-recovery/plans/{pid}", a.drGetPlan)
	r.Put("/disaster-recovery/plans/{pid}", a.drSavePlan)
	r.Delete("/disaster-recovery/plans/{pid}", a.drDeletePlan)
	r.Post("/disaster-recovery/plans/{pid}/runs", a.drStartRun)
	r.Get("/disaster-recovery/runs/{runId}", a.drGetRun)
	r.Post("/disaster-recovery/runs/{runId}/steps/{stepIdx}", a.drUpdateStep)
	r.Post("/disaster-recovery/runs/{runId}/finish", a.drFinishRun)
	r.Get("/disaster-recovery/runs/{runId}/export", a.drExportRun)
}

func (a *API) drHub(w http.ResponseWriter, r *http.Request) {
	st, err := a.store.GetDRHubStats(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, st)
}

func (a *API) drListPlans(w http.ResponseWriter, r *http.Request) {
	ps, err := a.store.ListRecoveryPlans(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	runs, _ := a.store.ListRecoveryRuns(r.Context(), "", 50)
	writeJSON(w, 200, map[string]any{"plans": ps, "runs": runs})
}

func (a *API) drGetPlan(w http.ResponseWriter, r *http.Request) {
	p, err := a.store.GetRecoveryPlan(r.Context(), chi.URLParam(r, "pid"))
	if err != nil {
		writeError(w, 404, "plan not found")
		return
	}
	runs, _ := a.store.ListRecoveryRuns(r.Context(), p.ID, 50)
	writeJSON(w, 200, map[string]any{"plan": p, "runs": runs})
}

func validJSONArray(raw json.RawMessage) bool {
	var x []json.RawMessage
	return len(raw) == 0 || json.Unmarshal(raw, &x) == nil
}

func (a *API) drSavePlan(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	var p store.RecoveryPlan
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&p); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Tier == "" {
		p.Tier = "tier2"
	}
	if p.Name == "" || len(p.Name) > 200 || (p.Tier != "tier1" && p.Tier != "tier2" && p.Tier != "tier3") ||
		p.RPOMinutes < 0 || p.RTOMinutes < 0 || !validJSONArray(p.Steps) || !validJSONArray(p.Contacts) {
		writeError(w, 400, "name, tier (tier1-3), non-negative RPO/RTO and step/contact lists are required")
		return
	}
	for _, s := range [][]string{p.ServerIDs, p.GroupIDs, p.DependsOn} {
		_ = s
	}
	if p.ServerIDs == nil {
		p.ServerIDs = []string{}
	}
	if p.GroupIDs == nil {
		p.GroupIDs = []string{}
	}
	if p.DependsOn == nil {
		p.DependsOn = []string{}
	}
	if len(p.Steps) == 0 {
		p.Steps = json.RawMessage("[]")
	}
	if len(p.Contacts) == 0 {
		p.Contacts = json.RawMessage("[]")
	}
	ctx := r.Context()
	var err error
	if id := chi.URLParam(r, "pid"); id != "" {
		err = a.store.UpdateRecoveryPlan(ctx, id, &p)
		p.ID = id
	} else {
		p.CreatedBy = a.actor(r)
		err = a.store.CreateRecoveryPlan(ctx, &p)
	}
	switch {
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "a plan with this name already exists")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "plan not found")
		return
	case err != nil:
		writeError(w, 500, "database error")
		return
	}
	got, _ := a.store.GetRecoveryPlan(ctx, p.ID)
	writeJSON(w, 200, got)
}

func (a *API) drDeletePlan(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageBackups) {
		return
	}
	if err := a.store.DeleteRecoveryPlan(r.Context(), chi.URLParam(r, "pid")); err != nil {
		writeError(w, 404, "plan not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *API) drStartRun(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind string `json:"kind"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in)
	if in.Kind != "drill" && in.Kind != "incident" {
		writeError(w, 400, "kind must be drill or incident")
		return
	}
	run := &store.RecoveryRun{PlanID: chi.URLParam(r, "pid"), Kind: in.Kind, StartedBy: a.actor(r)}
	if err := a.store.CreateRecoveryRun(r.Context(), run); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "plan not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	got, _ := a.store.GetRecoveryRun(r.Context(), run.ID)
	writeJSON(w, 201, got)
}

func (a *API) drGetRun(w http.ResponseWriter, r *http.Request) {
	run, err := a.store.GetRecoveryRun(r.Context(), chi.URLParam(r, "runId"))
	if err != nil {
		writeError(w, 404, "run not found")
		return
	}
	plan, _ := a.store.GetRecoveryPlan(r.Context(), run.PlanID)
	writeJSON(w, 200, map[string]any{"run": run, "plan": plan})
}

func (a *API) drUpdateStep(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(chi.URLParam(r, "stepIdx"))
	if err != nil || idx < 0 {
		writeError(w, 400, "invalid step index")
		return
	}
	var in struct {
		Done bool   `json:"done"`
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil || len(in.Note) > 2000 {
		writeError(w, 400, "invalid JSON body")
		return
	}
	if err := a.store.UpdateRecoveryRunStep(r.Context(), chi.URLParam(r, "runId"), idx, in.Done, in.Note, a.actor(r)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, 409, "run is finished")
			return
		}
		writeError(w, 404, "run or step not found")
		return
	}
	run, _ := a.store.GetRecoveryRun(r.Context(), chi.URLParam(r, "runId"))
	writeJSON(w, 200, run)
}

func (a *API) drFinishRun(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Status string `json:"status"`
		Notes  string `json:"notes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil ||
		(in.Status != "passed" && in.Status != "failed" && in.Status != "aborted") {
		writeError(w, 400, "status must be passed, failed or aborted")
		return
	}
	if err := a.store.FinishRecoveryRun(r.Context(), chi.URLParam(r, "runId"), in.Status, in.Notes); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, 409, "run already finished")
			return
		}
		writeError(w, 404, "run not found")
		return
	}
	run, _ := a.store.GetRecoveryRun(r.Context(), chi.URLParam(r, "runId"))
	writeJSON(w, 200, run)
}

func (a *API) drExportRun(w http.ResponseWriter, r *http.Request) {
	run, err := a.store.GetRecoveryRun(r.Context(), chi.URLParam(r, "runId"))
	if err != nil {
		writeError(w, 404, "run not found")
		return
	}
	plan, _ := a.store.GetRecoveryPlan(r.Context(), run.PlanID)
	md := runbookMarkdown(run, plan, time.Now().UTC())
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="runbook-%s.md"`, run.ID[:8]))
	_, _ = w.Write([]byte(md))
}

func mdEsc(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }

// runbookMarkdown renders a recovery run as a Markdown report.
func runbookMarkdown(run *store.RecoveryRun, plan *store.RecoveryPlan, now time.Time) string {
	var b strings.Builder
	name := "Recovery plan"
	if plan != nil {
		name = plan.Name
	}
	fmt.Fprintf(&b, "# %s — %s report\n\n", name, run.Kind)
	fmt.Fprintf(&b, "- **Status:** %s\n- **Started:** %s by %s\n", run.Status, run.StartedAt.Format(time.RFC3339), run.StartedBy)
	end := now
	if run.FinishedAt != nil {
		end = *run.FinishedAt
		fmt.Fprintf(&b, "- **Finished:** %s\n", run.FinishedAt.Format(time.RFC3339))
	}
	elapsed := int(end.Sub(run.StartedAt).Minutes())
	fmt.Fprintf(&b, "- **Elapsed:** %d min (RTO target %d min)%s\n", elapsed, run.RTOMinutes, map[bool]string{true: " — **RTO exceeded**", false: ""}[run.RTOMinutes > 0 && elapsed > run.RTOMinutes])
	if run.DataLossSeconds != nil {
		fmt.Fprintf(&b, "- **Estimated data loss:** %d min (RPO target %d min)\n", *run.DataLossSeconds/60, run.RPOMinutes)
	}
	var steps []store.RunStepState
	_ = json.Unmarshal(run.Steps, &steps)
	done := 0
	for _, s := range steps {
		if s.Done {
			done++
		}
	}
	fmt.Fprintf(&b, "\n## Steps (%d/%d complete)\n\n| # | Step | Done | Time | By | Note |\n|---|---|---|---|---|---|\n", done, len(steps))
	for i, s := range steps {
		at := ""
		if s.DoneAt != nil {
			at = s.DoneAt.Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s |\n", i+1, mdEsc(s.Title), map[bool]string{true: "yes", false: "no"}[s.Done], at, mdEsc(s.DoneBy), mdEsc(s.Note))
	}
	if strings.TrimSpace(run.Notes) != "" {
		fmt.Fprintf(&b, "\n## Notes\n\n%s\n", run.Notes)
	}
	fmt.Fprintf(&b, "\n_Generated %s_\n", now.Format(time.RFC3339))
	return b.String()
}
