package main

// Phase 9 balance.
//
//	POST /api/v1/fleet/bulk                {server_ids, action, value}
//	     actions: set_role, add_tag, remove_tag, set_tags, set_environment, set_group
//	GET  /api/v1/fleet/metrics/history     ?server_ids=a,b&range=1h   side-by-side comparison
//	POST /api/v1/alerts/{id}/assign        {assignee}  ("" clears)
//	GET  /api/v1/audit/export              ?format=csv|json&server_id=&action_prefix=&limit=
//
// The alert engine additionally evaluates disk_health (fullest filesystem %),
// network (throughput Mbit/s), service_failure (failed systemd units from the
// last service inventory) and certificate_expiry (days left on the TLS
// certificate served at host:443), and escalates unacknowledged alerts per the
// "alert_policies" global setting.

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

const maxBulkServers = 500
const maxCompareServers = 8

var bulkTagOK = func(t string) bool {
	if t == "" || len(t) > 40 {
		return false
	}
	for _, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func (a *API) phase9BalanceRoutes(r chi.Router) {
	r.Post("/fleet/bulk", a.fleetBulk)
	r.Get("/fleet/metrics/history", a.fleetHistory)
	r.Post("/alerts/{id}/assign", a.assignAlert)
	r.Get("/audit/export", a.exportAudit)
}

type bulkRequest struct {
	ServerIDs []string        `json:"server_ids"`
	Action    string          `json:"action"`
	Value     json.RawMessage `json:"value"`
}

type bulkResult struct {
	ServerID string `json:"server_id"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
}

// validateBulk checks a bulk request and returns the decoded scalar/list value.
func validateBulk(req bulkRequest) (string, []string, *string, error) {
	if len(req.ServerIDs) == 0 || len(req.ServerIDs) > maxBulkServers {
		return "", nil, nil, fmt.Errorf("server_ids must contain 1-%d ids", maxBulkServers)
	}
	for _, id := range req.ServerIDs {
		if _, err := uuid.Parse(id); err != nil {
			return "", nil, nil, errors.New("server_ids must be UUIDs")
		}
	}
	switch req.Action {
	case "set_tags":
		var tags []string
		if json.Unmarshal(req.Value, &tags) != nil || len(tags) > 32 {
			return "", nil, nil, errors.New("value must be a list of up to 32 tags")
		}
		for _, t := range tags {
			if !bulkTagOK(t) {
				return "", nil, nil, fmt.Errorf("invalid tag %q", t)
			}
		}
		return "", tags, nil, nil
	case "set_group":
		var g *string
		if json.Unmarshal(req.Value, &g) != nil {
			return "", nil, nil, errors.New("value must be a group id or null")
		}
		if g != nil {
			if _, err := uuid.Parse(*g); err != nil {
				return "", nil, nil, errors.New("invalid group id")
			}
		}
		return "", nil, g, nil
	case "set_role", "add_tag", "remove_tag", "set_environment":
		var v string
		if json.Unmarshal(req.Value, &v) != nil {
			return "", nil, nil, errors.New("value must be a string")
		}
		v = strings.TrimSpace(v)
		switch req.Action {
		case "set_role":
			if !store.ValidRole(v) {
				return "", nil, nil, errors.New("invalid role")
			}
		case "set_environment":
			if !store.ValidEnvironment(v) {
				return "", nil, nil, errors.New("invalid environment")
			}
		default:
			if !bulkTagOK(v) {
				return "", nil, nil, errors.New("invalid tag")
			}
		}
		return v, nil, nil, nil
	}
	return "", nil, nil, errors.New("unknown action")
}

func (a *API) fleetBulk(w http.ResponseWriter, r *http.Request) {
	var req bulkRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	v, list, group, err := validateBulk(req)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	envOf := map[string]string{}
	if req.Action == "set_group" {
		ps, err := a.store.ListServerPlacements(ctx)
		if err != nil {
			writeError(w, 500, "database error")
			return
		}
		for _, p := range ps {
			envOf[p.ServerID] = p.Environment
		}
	}
	results := make([]bulkResult, 0, len(req.ServerIDs))
	okCount := 0
	for _, id := range req.ServerIDs {
		var err error
		switch req.Action {
		case "set_role":
			err = a.store.SetServerRole(ctx, id, v)
		case "add_tag":
			err = a.store.AddServerTag(ctx, id, v)
		case "remove_tag":
			err = a.store.RemoveServerTag(ctx, id, v)
		case "set_tags":
			err = a.store.SetServerTags(ctx, id, list)
		case "set_environment":
			_, err = a.db.ExecContext(ctx, `UPDATE servers SET environment=$2 WHERE id=$1`, id, v)
		case "set_group":
			env, ok := envOf[id]
			if !ok {
				err = store.ErrNotFound
			} else {
				err = a.store.AssignServerGroup(ctx, id, group, env)
			}
		}
		res := bulkResult{ServerID: id, OK: err == nil}
		if errors.Is(err, store.ErrNotFound) {
			res.Error = "server not found"
		} else if err != nil {
			log.Printf("bulk %s %s: %v", req.Action, id, err)
			res.Error = "update failed"
		} else {
			okCount++
		}
		results = append(results, res)
	}
	a.audit(r, "fleet.bulk."+req.Action, "", map[string]any{"servers": len(req.ServerIDs), "succeeded": okCount, "value": string(req.Value)})
	writeJSON(w, 200, map[string]any{"results": results, "succeeded": okCount, "failed": len(results) - okCount})
}

func (a *API) fleetHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ids := []string{}
	for _, id := range strings.Split(q.Get("server_ids"), ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := uuid.Parse(id); err != nil {
			writeError(w, 400, "server_ids must be UUIDs")
			return
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > maxCompareServers {
		writeError(w, 400, fmt.Sprintf("choose 1-%d servers", maxCompareServers))
		return
	}
	plan, err := store.PlanHistory(q.Get("range"), nil, nil, time.Now(), a.cfg.RawRetention)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	series := map[string]any{}
	for _, id := range ids {
		h, err := a.store.HistoryMetrics(r.Context(), id, plan)
		if err != nil {
			log.Printf("fleet history %s: %v", id, err)
			writeError(w, 500, "database error")
			return
		}
		series[id] = h
	}
	writeJSON(w, 200, map[string]any{"range": q.Get("range"), "series": series})
}

func (a *API) assignAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "alert")
	if !ok {
		return
	}
	var body struct {
		Assignee string `json:"assignee"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	body.Assignee = strings.TrimSpace(body.Assignee)
	if len(body.Assignee) > 64 {
		writeError(w, 400, "assignee too long")
		return
	}
	if err := a.store.AssignAlert(r.Context(), id, body.Assignee); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 409, "alert not found or already resolved")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "alert.assign", "", map[string]any{"alert_id": id, "assignee": body.Assignee})
	writeJSON(w, 200, map[string]string{"status": "assigned", "assigned_to": body.Assignee})
}

const maxAuditExport = 10000

func (a *API) exportAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeError(w, 400, "format must be csv or json")
		return
	}
	f := store.AuditFilter{ActionPrefix: strings.TrimSpace(q.Get("action_prefix")), Limit: 200}
	if sid := strings.TrimSpace(q.Get("server_id")); sid != "" {
		if _, err := uuid.Parse(sid); err != nil {
			writeError(w, 400, "server_id must be a UUID")
			return
		}
		f.ServerID = sid
	}
	limit := maxAuditExport
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n < limit {
		limit = n
	}
	var all []store.AuditEvent
	for len(all) < limit {
		page, err := a.store.ListAudit(r.Context(), f)
		if err != nil {
			writeError(w, 500, "database error")
			return
		}
		all = append(all, page...)
		if len(page) < f.Limit {
			break
		}
		f.BeforeID = page[len(page)-1].ID
	}
	if len(all) > limit {
		all = all[:limit]
	}
	a.audit(r, "audit.export", f.ServerID, map[string]any{"format": format, "rows": len(all)})
	name := "activity-" + time.Now().UTC().Format("20060102-150405") + "." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if format == "json" {
		writeJSON(w, 200, map[string]any{"events": all})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(200)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "created_at", "actor", "action", "server_id", "metadata"})
	for _, e := range all {
		sid := ""
		if e.ServerID != nil {
			sid = *e.ServerID
		}
		_ = cw.Write([]string{strconv.FormatInt(e.ID, 10), e.CreatedAt.UTC().Format(time.RFC3339), csvSafe(e.Actor), csvSafe(e.Action), sid, csvSafe(string(e.Metadata))})
	}
	cw.Flush()
}

// csvSafe neutralises spreadsheet formula injection.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ---------------------------------------------------------------- alert engine extensions

type alertPolicy struct {
	EscalationEnabled    bool `json:"escalation_enabled"`
	EscalateAfterMinutes int  `json:"escalate_after_minutes"`
	MaxEscalationLevel   int  `json:"max_escalation_level"`
	RenotifyOnEscalation bool `json:"renotify_on_escalation"`
}

func (a *API) loadAlertPolicy(ctx context.Context) alertPolicy {
	p := alertPolicy{EscalationEnabled: true, EscalateAfterMinutes: 30, MaxEscalationLevel: 3, RenotifyOnEscalation: true}
	if raw, err := a.store.GetGlobalSetting(ctx, "alert_policies"); err == nil {
		_ = json.Unmarshal(raw, &p)
	}
	if p.EscalateAfterMinutes < 1 {
		p.EscalateAfterMinutes = 1
	}
	if p.MaxEscalationLevel < 1 {
		p.MaxEscalationLevel = 1
	}
	return p
}

// escalateAlerts bumps stale unacknowledged alerts and re-notifies channels.
func (a *API) escalateAlerts(ctx context.Context) {
	p := a.loadAlertPolicy(ctx)
	if !p.EscalationEnabled {
		return
	}
	esc, err := a.store.EscalateStaleAlerts(ctx, time.Duration(p.EscalateAfterMinutes)*time.Minute, p.MaxEscalationLevel)
	if err != nil {
		log.Printf("alerts: escalate: %v", err)
		return
	}
	if len(esc) == 0 || !p.RenotifyOnEscalation {
		return
	}
	for i := range esc {
		owner := esc[i].AssignedTo
		if owner == "" {
			owner = "unassigned"
		}
		esc[i].Title = fmt.Sprintf("[Escalation %d] %s", esc[i].EscalationLevel, esc[i].Title)
		esc[i].Message = fmt.Sprintf("%s (still unacknowledged; owner: %s)", esc[i].Message, owner)
	}
	a.dispatchAlerts(ctx, esc)
}

// certCache avoids probing TLS more often than every 6 hours per host.
type certEntry struct {
	at       time.Time
	daysLeft float64
	ok       bool
}

var certCache = map[string]certEntry{}

var probeCert = func(host string) (float64, bool) {
	h := host
	if _, _, err := net.SplitHostPort(h); err != nil {
		h = net.JoinHostPort(host, "443")
	}
	d := &net.Dialer{Timeout: 4 * time.Second}
	// Verification is skipped deliberately: we want the expiry of whatever is
	// served (including self-signed certificates), not trust validation.
	conn, err := tls.DialWithDialer(d, "tcp", h, &tls.Config{InsecureSkipVerify: true, ServerName: strings.Split(h, ":")[0]}) // #nosec G402
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return 0, false
	}
	return time.Until(certs[0].NotAfter).Hours() / 24, true
}

type raiseFn func(s Server, rule store.AlertRule, value float64, title, msg string)
type resolveFn func(serverID, metric string)

// evaluateExtendedAlerts handles disk_health, network, service_failure and
// certificate_expiry rules for one server.
func (a *API) evaluateExtendedAlerts(ctx context.Context, ev *alertEvaluator, s Server, byMetric map[string][]store.AlertRule, now time.Time, raise raiseFn, resolve resolveFn) {
	check := func(metric string, v float64, have bool, title, msg func(store.AlertRule) string) {
		rules := byMetric[metric]
		if len(rules) == 0 || !have {
			return
		}
		breached := false
		for _, rule := range rules {
			key := s.ID + "|" + rule.ID
			if !compare(rule.Operator, v, rule.Threshold) {
				delete(ev.breachSince, key)
				continue
			}
			breached = true
			since, ok := ev.breachSince[key]
			if !ok {
				ev.breachSince[key] = now
				since = now
			}
			if now.Sub(since) >= time.Duration(rule.DurationSeconds)*time.Second {
				raise(s, rule, v, title(rule), msg(rule))
			}
		}
		if !breached {
			resolve(s.ID, metric)
		}
	}

	if len(byMetric["disk_health"])+len(byMetric["network"]) > 0 {
		if l, err := a.store.LatestMetrics(ctx, s.ID); err == nil && now.Sub(l.ReceivedAt) < 5*time.Minute {
			worst, mount := 0.0, ""
			for _, d := range l.Snapshot.Disks {
				if d.UsedPercent > worst {
					worst, mount = d.UsedPercent, d.MountPoint
				}
			}
			check("disk_health", worst, len(l.Snapshot.Disks) > 0,
				func(store.AlertRule) string { return "Filesystem " + mount + " nearly full on " + s.Name },
				func(r store.AlertRule) string {
					return fmt.Sprintf("%s is %.1f%% used (threshold %.0f%%)", mount, worst, r.Threshold)
				})
			n := l.Snapshot.Network
			mbit := (n.RxBytesPerSec + n.TxBytesPerSec) * 8 / 1e6
			check("network", mbit, n.RateValid,
				func(store.AlertRule) string { return "Network throughput alert on " + s.Name },
				func(r store.AlertRule) string {
					return fmt.Sprintf("Throughput %.1f Mbit/s (threshold %.0f Mbit/s)", mbit, r.Threshold)
				})
		}
	}

	if len(byMetric["service_failure"]) > 0 {
		failed, have, err := a.store.LatestFailedServices(ctx, s.ID)
		if err != nil {
			log.Printf("alerts: services %s: %v", s.ID, err)
		}
		check("service_failure", float64(len(failed)), have,
			func(store.AlertRule) string { return "Failed services on " + s.Name },
			func(store.AlertRule) string { return "Failed units: " + strings.Join(failed, ", ") })
	}

	if len(byMetric["certificate_expiry"]) > 0 && s.Host != "" {
		e, ok := certCache[s.Host]
		if !ok || now.Sub(e.at) > 6*time.Hour {
			days, good := probeCert(s.Host)
			e = certEntry{at: now, daysLeft: days, ok: good}
			certCache[s.Host] = e
		}
		check("certificate_expiry", e.daysLeft, e.ok,
			func(store.AlertRule) string { return "TLS certificate expiring on " + s.Name },
			func(store.AlertRule) string {
				return fmt.Sprintf("Certificate served by %s expires in %.0f days", s.Host, e.daysLeft)
			})
	}
}
