package main

// Phase 9 notification channels and observability integrations.
//
//	GET    /api/v1/notifications/channels
//	POST   /api/v1/notifications/channels
//	PUT    /api/v1/notifications/channels/{id}
//	DELETE /api/v1/notifications/channels/{id}
//	POST   /api/v1/notifications/channels/{id}/test
//	GET    /api/v1/observability/integrations
//	POST   /api/v1/observability/integrations
//	PUT    /api/v1/observability/integrations/{id}
//	DELETE /api/v1/observability/integrations/{id}
//	POST   /api/v1/observability/integrations/{id}/test
//	GET    /api/v1/observability/prometheus/targets   Prometheus HTTP SD

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mood810/hostkit/server/go/internal/mailer"
	"github.com/mood810/hostkit/server/go/internal/store"
)

var (
	channelTypes = map[string]bool{"slack": true, "discord": true, "telegram": true, "email": true, "webhook": true}
	obsTypes     = map[string]bool{"prometheus": true, "grafana": true, "loki": true, "alertmanager": true, "opentelemetry": true, "alloy": true, "node_exporter": true, "cadvisor": true}
	// Health check path appended to an integration's base URL.
	obsHealthPaths = map[string]string{"prometheus": "/-/healthy", "grafana": "/api/health", "loki": "/ready", "alertmanager": "/-/healthy", "opentelemetry": "/", "alloy": "/-/ready", "node_exporter": "/metrics", "cadvisor": "/healthz"}
	outboundClient = &http.Client{Timeout: 10 * time.Second}
)

func (a *API) observabilityRoutes(r chi.Router) {
	r.Get("/notifications/channels", a.listChannels)
	r.Post("/notifications/channels", a.saveChannel)
	r.Put("/notifications/channels/{id}", a.saveChannel)
	r.Delete("/notifications/channels/{id}", a.deleteChannel)
	r.Post("/notifications/channels/{id}/test", a.testChannel)
	r.Get("/observability/integrations", a.listIntegrations)
	r.Post("/observability/integrations", a.saveIntegration)
	r.Put("/observability/integrations/{id}", a.saveIntegration)
	r.Delete("/observability/integrations/{id}", a.deleteIntegration)
	r.Post("/observability/integrations/{id}/test", a.testIntegration)
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func cfgString(cfg json.RawMessage, key string) string {
	var m map[string]any
	_ = json.Unmarshal(cfg, &m)
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

// validateChannelConfig checks the fields each channel type needs.
func validateChannelConfig(typ string, cfg json.RawMessage) string {
	switch typ {
	case "slack", "discord", "webhook":
		if !validHTTPURL(cfgString(cfg, "webhook_url")) {
			return "webhook_url must be an http(s) URL"
		}
	case "telegram":
		if cfgString(cfg, "bot_token") == "" || cfgString(cfg, "chat_id") == "" {
			return "bot_token and chat_id are required"
		}
	case "email":
		if len(mailer.ParseRecipients(cfgString(cfg, "to"))) == 0 {
			return "to must contain at least one email address"
		}
		if cfgString(cfg, "smtp_host") == "" && !mailer.FromEnv().Configured() {
			return "smtp_host is required (or set SMTP_HOST/SMTP_USERNAME on the server)"
		}
	}
	return ""
}

// redactChannel hides secrets in channel config before responding.
func redactChannel(c store.NotificationChannel) store.NotificationChannel {
	var m map[string]any
	if json.Unmarshal(c.Config, &m) != nil || m == nil {
		return c
	}
	for _, k := range []string{"bot_token", "smtp_password", "secret"} {
		if s, ok := m[k].(string); ok && s != "" {
			m[k] = "********"
		}
	}
	c.Config, _ = json.Marshal(m)
	return c
}

func (a *API) listChannels(w http.ResponseWriter, r *http.Request) {
	cs, err := a.store.ListNotificationChannels(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	for i := range cs {
		cs[i] = redactChannel(cs[i])
	}
	writeJSON(w, 200, map[string]any{"channels": cs})
}

func (a *API) saveChannel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	in := store.NotificationChannel{Enabled: true}
	var prev store.NotificationChannel
	if id != "" {
		var ok bool
		if id, ok = idParam(w, r, "channel"); !ok {
			return
		}
		var err error
		prev, err = a.store.GetNotificationChannel(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "channel not found")
			return
		} else if err != nil {
			writeError(w, 500, "database error")
			return
		}
		in = prev
	}
	if !decodeJSONBody(w, r, &in) {
		return
	}
	in.ID = id
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 {
		writeError(w, 400, "name is required (max 80 characters)")
		return
	}
	if !channelTypes[in.Type] {
		writeError(w, 400, "invalid channel type")
		return
	}
	// Keep stored secrets when the client echoes the redacted placeholder.
	if id != "" {
		var nm, pm map[string]any
		if json.Unmarshal(in.Config, &nm) == nil && json.Unmarshal(prev.Config, &pm) == nil && nm != nil {
			for k, v := range nm {
				if v == "********" {
					nm[k] = pm[k]
				}
			}
			in.Config, _ = json.Marshal(nm)
		}
	}
	if msg := validateChannelConfig(in.Type, in.Config); msg != "" {
		writeError(w, 400, msg)
		return
	}
	var err error
	if id == "" {
		err = a.store.CreateNotificationChannel(r.Context(), &in)
	} else {
		err = a.store.UpdateNotificationChannel(r.Context(), &in)
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	status := 200
	if id == "" {
		status = 201
	}
	writeJSON(w, status, redactChannel(in))
}

func (a *API) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "channel")
	if !ok {
		return
	}
	if err := a.store.DeleteNotificationChannel(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "channel not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}

func (a *API) testChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "channel")
	if !ok {
		return
	}
	c, err := a.store.GetNotificationChannel(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "channel not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	code, err := sendNotification(r.Context(), c, "Test notification", "This is a test message from HostKit.", "info")
	res := map[string]any{"ok": err == nil, "status_code": code}
	if err != nil {
		res["error"] = err.Error()
	}
	writeJSON(w, 200, res)
}

// sendNotification delivers one message to a channel and returns the HTTP
// status received from the provider.
func sendNotification(ctx context.Context, c store.NotificationChannel, title, message, severity string) (int, error) {
	text := fmt.Sprintf("[%s] %s\n%s", strings.ToUpper(severity), title, message)
	var target string
	var payload any
	switch c.Type {
	case "slack":
		target, payload = cfgString(c.Config, "webhook_url"), map[string]string{"text": text}
	case "discord":
		target, payload = cfgString(c.Config, "webhook_url"), map[string]string{"content": text}
	case "webhook":
		target, payload = cfgString(c.Config, "webhook_url"), map[string]any{"title": title, "message": message, "severity": severity, "sent_at": time.Now().UTC()}
	case "telegram":
		target = "https://api.telegram.org/bot" + cfgString(c.Config, "bot_token") + "/sendMessage"
		payload = map[string]string{"chat_id": cfgString(c.Config, "chat_id"), "text": text}
	case "email":
		return 0, sendEmail(ctx, c, title, text)
	default:
		return 0, errors.New("unsupported channel type")
	}
	if !validHTTPURL(target) {
		return 0, errors.New("channel URL is not configured")
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := outboundClient.Do(req)
	if err != nil {
		return 0, errors.New("delivery failed: could not reach provider")
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("provider responded with HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// sendEmail delivers an email notification. Server-wide SMTP_* settings are
// the default; a channel's own smtp_* fields override them when smtp_host is set.
func sendEmail(ctx context.Context, c store.NotificationChannel, title, text string) error {
	override := mailer.Config{
		Host:     cfgString(c.Config, "smtp_host"),
		Username: cfgString(c.Config, "smtp_user"),
		Password: cfgString(c.Config, "smtp_password"),
		From:     cfgString(c.Config, "from"),
	}
	if p := cfgString(c.Config, "smtp_port"); p != "" {
		fmt.Sscanf(p, "%d", &override.Port)
	}
	override.Secure = override.Port == 465
	if v := strings.ToLower(cfgString(c.Config, "smtp_secure")); v != "" {
		override.Secure = v == "true" || v == "1" || v == "yes"
	}
	cfg := mailer.FromEnv().Merge(override)
	return mailer.Send(ctx, cfg, mailer.ParseRecipients(cfgString(c.Config, "to")), "[HostKit] "+title, text)
}

func redactIntegration(o store.ObservabilityIntegration) store.ObservabilityIntegration {
	o.APIToken = ""
	return o
}

func (a *API) listIntegrations(w http.ResponseWriter, r *http.Request) {
	os, err := a.store.ListObservabilityIntegrations(r.Context())
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	for i := range os {
		os[i] = redactIntegration(os[i])
	}
	writeJSON(w, 200, map[string]any{"integrations": os})
}

func (a *API) saveIntegration(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	in := store.ObservabilityIntegration{Enabled: true}
	if id != "" {
		var ok bool
		if id, ok = idParam(w, r, "integration"); !ok {
			return
		}
		cur, err := a.store.GetObservabilityIntegration(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "integration not found")
			return
		} else if err != nil {
			writeError(w, 500, "database error")
			return
		}
		in = cur
		in.APIToken = ""
	}
	if !decodeJSONBody(w, r, &in) {
		return
	}
	in.ID = id
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimRight(strings.TrimSpace(in.URL), "/")
	if in.Name == "" || len(in.Name) > 80 {
		writeError(w, 400, "name is required (max 80 characters)")
		return
	}
	if !obsTypes[in.Type] {
		writeError(w, 400, "invalid integration type")
		return
	}
	if !validHTTPURL(in.URL) {
		writeError(w, 400, "url must be an http(s) URL")
		return
	}
	if err := a.store.UpsertObservabilityIntegration(r.Context(), &in); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "integration not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	status := 200
	if id == "" {
		status = 201
	}
	writeJSON(w, status, redactIntegration(in))
}

func (a *API) deleteIntegration(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "integration")
	if !ok {
		return
	}
	if err := a.store.DeleteObservabilityIntegration(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "integration not found")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	w.WriteHeader(204)
}

func (a *API) testIntegration(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r, "integration")
	if !ok {
		return
	}
	o, err := a.store.GetObservabilityIntegration(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "integration not found")
		return
	} else if err != nil {
		writeError(w, 500, "database error")
		return
	}
	health, code, latency, msg := checkIntegration(r.Context(), o)
	_ = a.store.UpdateObservabilityHealth(r.Context(), id, health)
	writeJSON(w, 200, map[string]any{"health_status": health, "status_code": code, "latency_ms": latency, "message": msg})
}

// checkIntegration probes an integration's health endpoint.
func checkIntegration(ctx context.Context, o store.ObservabilityIntegration) (health string, code int, latencyMs int64, msg string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.URL+obsHealthPaths[o.Type], nil)
	if err != nil {
		return "down", 0, 0, "invalid URL"
	}
	if o.APIToken != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIToken)
	}
	start := time.Now()
	resp, err := outboundClient.Do(req)
	latencyMs = time.Since(start).Milliseconds()
	if err != nil {
		return "down", 0, latencyMs, "could not reach endpoint"
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode < 300 && latencyMs < 3000:
		return "healthy", resp.StatusCode, latencyMs, "ok"
	case resp.StatusCode < 300:
		return "degraded", resp.StatusCode, latencyMs, "slow response"
	case resp.StatusCode < 500:
		return "degraded", resp.StatusCode, latencyMs, fmt.Sprintf("HTTP %d", resp.StatusCode)
	default:
		return "down", resp.StatusCode, latencyMs, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
}

type promTargetGroup struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

// prometheusTargets serves Prometheus HTTP service discovery: one target
// group per server, pointing at the agent's metrics port (AGENT_METRICS_PORT,
// default 9100).
//
// Prometheus cannot hold a dashboard session, so this route sits outside the
// admin group and requires PROMETHEUS_SD_TOKEN (Authorization: Bearer or
// ?token=). An admin session or ADMIN_API_TOKEN also works.
func (a *API) prometheusSD(w http.ResponseWriter, r *http.Request) {
	if want := strings.TrimSpace(os.Getenv("PROMETHEUS_SD_TOKEN")); want != "" {
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			a.prometheusTargets(w, r)
			return
		}
	}
	a.requireAdmin(http.HandlerFunc(a.prometheusTargets)).ServeHTTP(w, r)
}

func (a *API) prometheusTargets(w http.ResponseWriter, r *http.Request) {
	port := strings.TrimSpace(os.Getenv("AGENT_METRICS_PORT"))
	if port == "" {
		port = "9100"
	}
	rows, err := a.db.QueryContext(r.Context(), `SELECT s.id, s.name, s.host, s.environment, COALESCE(g.name,'')
		FROM servers s LEFT JOIN server_groups g ON g.id=s.group_id ORDER BY s.name`)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := []promTargetGroup{}
	for rows.Next() {
		var id, name, host, env, group string
		if err := rows.Scan(&id, &name, &host, &env, &group); err != nil {
			writeError(w, 500, "database error")
			return
		}
		if host == "" {
			continue
		}
		out = append(out, promTargetGroup{
			Targets: []string{host + ":" + port},
			Labels:  map[string]string{"server_id": id, "server_name": name, "environment": env, "group": group, "job": "hostkit-agent"},
		})
	}
	writeJSON(w, 200, out)
}
