package main

// Per-server notification channels and alert threshold overrides.
//
//	GET  /api/v1/servers/{id}/notifications
//	PUT  /api/v1/servers/{id}/notifications
//	POST /api/v1/servers/{id}/notifications/test   {ServerChannel}
//	GET  /api/v1/servers/{id}/alert-rules
//	PUT  /api/v1/servers/{id}/alert-rules
//	POST /api/v1/servers/{id}/silence              {duration_minutes}

import (
	"github.com/mood810/hostkit/server/go/internal/mailer"

	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

var (
	telegramTokenRe = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{20,64}$`)
	chatIDRe        = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$`)
	serviceNameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$`)
	notifyClient    = &http.Client{Timeout: 10 * time.Second}
)

func (a *API) notificationRoutes(r chi.Router) {
	r.Get("/servers/{id}/notifications", a.getServerNotifications)
	r.Put("/servers/{id}/notifications", a.putServerNotifications)
	r.Post("/servers/{id}/notifications/test", a.testServerNotification)
	r.Get("/servers/{id}/alert-rules", a.getServerAlertRules)
	r.Put("/servers/{id}/alert-rules", a.putServerAlertRules)
	r.Post("/servers/{id}/silence", a.silenceServer)
}

// serverUUID parses {id} and confirms the server exists; returns its display name.
func (a *API) serverUUID(w http.ResponseWriter, r *http.Request) (uuid.UUID, string, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, 404, "server not found")
		return id, "", false
	}
	s, err := a.store.GetServerSettings(r.Context(), id.String())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "server not found")
		return id, "", false
	}
	if err != nil {
		writeError(w, 500, "database error")
		return id, "", false
	}
	name := s.Hostname
	if name == "" {
		name = s.Name
	}
	return id, name, true
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, 400, "invalid JSON payload")
		return false
	}
	return true
}

func validHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && len(raw) <= 2048
}

// ValidateChannel normalises and checks one channel's configuration.
func ValidateChannel(c *store.ServerChannel) error {
	if c.Config == nil {
		c.Config = map[string]string{}
	}
	for k, v := range c.Config {
		c.Config[k] = strings.TrimSpace(v)
	}
	cfg := c.Config
	switch c.Type {
	case "telegram":
		if !telegramTokenRe.MatchString(cfg["bot_token"]) {
			return errors.New("telegram: invalid bot token")
		}
		if !chatIDRe.MatchString(cfg["chat_id"]) {
			return errors.New("telegram: invalid chat ID")
		}
	case "discord", "slack", "webhook":
		if !validHTTPSURL(cfg["webhook_url"]) {
			return fmt.Errorf("%s: webhook URL must be a valid http(s) URL", c.Type)
		}
	case "email":
		list := strings.FieldsFunc(cfg["emails"], func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' })
		if len(list) == 0 || len(list) > 20 {
			return errors.New("email: provide 1-20 addresses")
		}
		for _, e := range list {
			if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
				return errors.New("email: invalid address " + e)
			}
		}
		cfg["emails"] = strings.Join(list, ",")
	case "pagerduty":
		if len(cfg["routing_key"]) < 20 || len(cfg["routing_key"]) > 64 {
			return errors.New("pagerduty: invalid routing key")
		}
	default:
		return errors.New("unknown channel type " + c.Type)
	}
	return nil
}

// SecretMask replaces stored secret values in API responses.
const SecretMask = "••••••••"

// channelSecretKeys lists the config keys treated as credentials per channel type.
var channelSecretKeys = map[string][]string{
	"telegram": {"bot_token"}, "discord": {"webhook_url"}, "slack": {"webhook_url"},
	"webhook": {"webhook_url"}, "pagerduty": {"routing_key"},
}

// RedactNotifications returns a copy with secret values masked and SecretsSet filled.
func RedactNotifications(n *store.ServerNotifications) *store.ServerNotifications {
	out := *n
	out.Channels = make([]store.ServerChannel, len(n.Channels))
	for i, c := range n.Channels {
		cfg := make(map[string]string, len(c.Config))
		for k, v := range c.Config {
			cfg[k] = v
		}
		set := map[string]bool{}
		for _, k := range channelSecretKeys[c.Type] {
			set[k] = cfg[k] != ""
			if cfg[k] != "" {
				cfg[k] = SecretMask
			}
		}
		c.Config, c.SecretsSet = cfg, set
		out.Channels[i] = c
	}
	return &out
}

// MergeChannelSecrets keeps the stored secret for any secret field sent empty or
// masked. Channels are paired by type and order: the nth incoming channel of a
// type inherits from the nth stored channel of that type, so two Slack
// channels never swap or share webhook URLs.
func MergeChannelSecrets(in []store.ServerChannel, stored []store.ServerChannel) {
	byType := map[string][]store.ServerChannel{}
	for _, s := range stored {
		byType[s.Type] = append(byType[s.Type], s)
	}
	seen := map[string]int{}
	for i := range in {
		c := &in[i]
		if c.Config == nil {
			c.Config = map[string]string{}
		}
		n := seen[c.Type]
		seen[c.Type] = n + 1
		var old *store.ServerChannel
		if prev := byType[c.Type]; n < len(prev) {
			old = &prev[n]
		}
		for _, k := range channelSecretKeys[c.Type] {
			v := strings.TrimSpace(c.Config[k])
			if v != "" && v != SecretMask {
				continue
			}
			c.Config[k] = ""
			if old != nil {
				c.Config[k] = old.Config[k]
			}
		}
		c.SecretsSet = nil
	}
}

func (a *API) getServerNotifications(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	n, err := a.store.GetServerNotifications(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, RedactNotifications(n))
}

func (a *API) putServerNotifications(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	var in store.ServerNotifications
	if !decodeStrict(w, r, &in) {
		return
	}
	in.ServerID = id
	if len(in.Channels) > 20 {
		writeError(w, 422, "at most 20 channels")
		return
	}
	stored, err := a.store.GetServerNotifications(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	MergeChannelSecrets(in.Channels, stored.Channels)
	for i := range in.Channels {
		// Disabled channels may be saved incomplete; enabled ones must be valid.
		if err := ValidateChannel(&in.Channels[i]); err != nil && in.Channels[i].Enabled {
			writeError(w, 422, err.Error())
			return
		}
	}
	if err := a.store.SaveServerNotifications(r.Context(), &in); err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, in)
}

func postJSON(ctx context.Context, target string, body any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Edge-Dhibix")
	resp, err := notifyClient.Do(req)
	if err != nil {
		return fmt.Errorf("delivery failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("remote returned %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// SendTestPing delivers a test message to one channel.
func SendTestPing(ctx context.Context, c store.ServerChannel, host string) error {
	text := "Test notification from server " + host
	cfg := c.Config
	switch c.Type {
	case "telegram":
		return postJSON(ctx, "https://api.telegram.org/bot"+cfg["bot_token"]+"/sendMessage", map[string]any{"chat_id": cfg["chat_id"], "text": text})
	case "discord":
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"embeds": []map[string]any{{
			"title": "HostKit", "description": text, "color": 0xF59E0B, "timestamp": time.Now().UTC().Format(time.RFC3339)}}})
	case "slack":
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"text": text})
	case "webhook":
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"event": "test", "server": host, "message": text, "sent_at": time.Now().UTC()})
	case "email":
		mc := mailer.FromEnv()
		if !mc.Configured() {
			return errors.New("email delivery is not configured: set SMTP_HOST, SMTP_USERNAME and SMTP_PASSWORD on the backend")
		}
		to := mailer.ParseRecipients(cfg["emails"])
		if len(to) == 0 {
			return errors.New("enter at least one email address")
		}
		return mailer.Send(ctx, mc, to, "[HostKit] Test notification for "+host,
			text+"\n\nIf you received this, alerts for this server will reach this address.")
	case "pagerduty":
		return postJSON(ctx, "https://events.pagerduty.com/v2/enqueue", map[string]any{"routing_key": cfg["routing_key"],
			"event_action": "trigger", "dedup_key": "test:" + host, "payload": map[string]any{"summary": text, "source": "hostkit", "severity": "info"}})
	default:
		return errors.New("test delivery is not supported for " + c.Type)
	}
}

func (a *API) testServerNotification(w http.ResponseWriter, r *http.Request) {
	_, host, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	var c store.ServerChannel
	if !decodeStrict(w, r, &c) {
		return
	}
	if err := ValidateChannel(&c); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if err := SendTestPing(ctx, c, host); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "Ping delivered"})
}

// ValidateAlertRules checks ranges and warning <= critical ordering.
func ValidateAlertRules(in *store.ServerAlertRules) error {
	pairs := []struct {
		name      string
		warn, crt float64
	}{{"cpu", in.CPUWarningPct, in.CPUCriticalPct}, {"memory", in.MemoryWarningPct, in.MemoryCriticalPct}, {"disk", in.DiskWarningPct, in.DiskCriticalPct}}
	for _, p := range pairs {
		if p.warn < 0 || p.warn > 100 || p.crt < 0 || p.crt > 100 {
			return fmt.Errorf("%s thresholds must be 0-100%%", p.name)
		}
		if p.warn > p.crt {
			return fmt.Errorf("%s warning must not exceed critical", p.name)
		}
	}
	if in.CPUDurationSec < 0 || in.CPUDurationSec > 86400 {
		return errors.New("cpu duration must be 0-86400 seconds")
	}
	if in.DiskMinFreeGB < 0 || in.DiskMinFreeGB > 100000 {
		return errors.New("minimum free disk must be 0-100000 GB")
	}
	if in.HeartbeatTimeoutSec < 30 || in.HeartbeatTimeoutSec > 86400 {
		return errors.New("heartbeat timeout must be 30-86400 seconds")
	}
	if len(in.WatchdogServices) > 50 {
		return errors.New("at most 50 watchdog services")
	}
	seen := map[string]bool{}
	svc := []string{}
	for _, s := range in.WatchdogServices {
		s = strings.TrimSpace(s)
		if !serviceNameRe.MatchString(s) {
			return errors.New("invalid service name " + s)
		}
		if !seen[s] {
			seen[s] = true
			svc = append(svc, s)
		}
	}
	in.WatchdogServices = svc
	return nil
}

func (a *API) getServerAlertRules(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	out, err := a.store.GetServerAlertRules(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) putServerAlertRules(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	var in store.ServerAlertRules
	if !decodeStrict(w, r, &in) {
		return
	}
	in.ServerID = id
	if err := ValidateAlertRules(&in); err != nil {
		writeError(w, 422, err.Error())
		return
	}
	if err := a.store.SaveServerAlertRules(r.Context(), &in); err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, in)
}

func (a *API) silenceServer(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverUUID(w, r)
	if !ok {
		return
	}
	var in struct {
		DurationMinutes int `json:"duration_minutes"`
	}
	if !decodeStrict(w, r, &in) {
		return
	}
	if in.DurationMinutes < 0 || in.DurationMinutes > 7*24*60 {
		writeError(w, 422, "duration must be 0-10080 minutes (0 unsilences)")
		return
	}
	if err := a.store.SilenceServerAlerts(r.Context(), id, in.DurationMinutes); err != nil {
		writeError(w, 500, "database error")
		return
	}
	out, err := a.store.GetServerAlertRules(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, out)
}
