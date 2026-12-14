package main

// Per-server alert evaluation and delivery.
//
// When a server's alert rules do not inherit the global rules, its CPU,
// memory, disk and heartbeat are checked against its own thresholds. New and
// resolved alerts are delivered to the server's own channels (filtered by
// its event subscriptions) or, when it inherits or has no enabled custom
// channel, to the global channels (the default fallback).
// Alerts are still recorded while a server is silenced; only delivery is
// suppressed.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/mailer"
	"github.com/mood810/hostkit/server/go/internal/store"
)

// alertEvent is a newly raised or newly resolved alert awaiting delivery.
type alertEvent struct {
	Alert    store.Alert
	Resolved bool
}

// severityFor classifies v against warning/critical thresholds (0 disables a level).
func severityFor(v, warn, crit float64) (string, float64) {
	if crit > 0 && v >= crit {
		return "critical", crit
	}
	if warn > 0 && v >= warn {
		return "warning", warn
	}
	return "", 0
}

// channelWantsEvent applies a server's event subscriptions.
func channelWantsEvent(ev store.ServerEvents, metric, severity string) bool {
	switch metric {
	case "backup_failure", "restore_failure":
		return ev.Backups
	case "maintenance_failure":
		return ev.Lifecycle
	}
	if severity == "critical" {
		return ev.Critical
	}
	return ev.Warning
}

// isSilenced reports whether delivery for a server is currently muted.
func isSilenced(r *store.ServerAlertRules, now time.Time) bool {
	return r != nil && r.SilencedUntil != nil && r.SilencedUntil.After(now)
}

// loadServerRules fetches per-server rules for every server (nil on error).
func (a *API) loadServerRules(ctx context.Context, servers []Server) map[string]*store.ServerAlertRules {
	out := map[string]*store.ServerAlertRules{}
	for _, s := range servers {
		id, err := uuid.Parse(s.ID)
		if err != nil {
			continue
		}
		r, err := a.store.GetServerAlertRules(ctx, id)
		if err != nil {
			log.Printf("alerts: server rules %s: %v", s.ID, err)
			continue
		}
		out[s.ID] = r
	}
	return out
}

// evalServerOverrides checks one server against its own thresholds.
func (a *API) evalServerOverrides(ctx context.Context, ev *alertEvaluator, s Server, sr *store.ServerAlertRules, now time.Time,
	raise func(s Server, metric, severity string, value, threshold float64, title, msg string), resolve func(serverID, metric string)) {
	if s.LastSeen != nil {
		age := now.Sub(*s.LastSeen).Seconds()
		if age > float64(sr.HeartbeatTimeoutSec) {
			raise(s, "agent_offline", "critical", age, float64(sr.HeartbeatTimeoutSec), "Agent offline on "+s.Name,
				fmt.Sprintf("No heartbeat from %s for %.0fs (threshold %ds)", s.Name, age, sr.HeartbeatTimeoutSec))
		} else {
			resolve(s.ID, "agent_offline")
		}
	}
	l, err := a.buildLatest(ctx, s.ID, serverState{LastSeen: s.LastSeen, Revoked: s.AgentDisconnected}, now)
	if err != nil || l.Stale {
		return
	}
	cpuKey := s.ID + "|srv|cpu"
	if sev, th := severityFor(l.CPUPercent, sr.CPUWarningPct, sr.CPUCriticalPct); sev != "" {
		since, ok := ev.breachSince[cpuKey]
		if !ok {
			since = now
			ev.breachSince[cpuKey] = now
		}
		if now.Sub(since) >= time.Duration(sr.CPUDurationSec)*time.Second {
			raise(s, "cpu", sev, l.CPUPercent, th, "High CPU usage on "+s.Name,
				fmt.Sprintf("CPU usage %.1f%% exceeded %s threshold %.0f%%", l.CPUPercent, sev, th))
		}
	} else {
		delete(ev.breachSince, cpuKey)
		resolve(s.ID, "cpu")
	}
	mem := pct(l.MemoryUsedBytes, l.MemoryTotalBytes)
	if sev, th := severityFor(mem, sr.MemoryWarningPct, sr.MemoryCriticalPct); sev != "" {
		raise(s, "memory", sev, mem, th, "High Memory usage on "+s.Name,
			fmt.Sprintf("Memory usage %.1f%% exceeded %s threshold %.0f%%", mem, sev, th))
	} else {
		resolve(s.ID, "memory")
	}
	disk := pct(l.DiskUsedBytes, l.DiskTotalBytes)
	sev, th := severityFor(disk, sr.DiskWarningPct, sr.DiskCriticalPct)
	msg := fmt.Sprintf("Disk usage %.1f%% exceeded %s threshold %.0f%%", disk, sev, th)
	if l.DiskTotalBytes > 0 && l.DiskTotalBytes >= l.DiskUsedBytes && sr.DiskMinFreeGB > 0 {
		free := float64(l.DiskTotalBytes-l.DiskUsedBytes) / 1e9
		if free < sr.DiskMinFreeGB {
			sev, th = "critical", sr.DiskMinFreeGB
			msg = fmt.Sprintf("Only %.1f GB free on %s (minimum %.0f GB)", free, s.Name, sr.DiskMinFreeGB)
		}
	}
	if sev != "" {
		raise(s, "disk", sev, disk, th, "Disk alert on "+s.Name, msg)
	} else {
		resolve(s.ID, "disk")
	}
}

// routeAlertEvents delivers raised/resolved alerts per server configuration.
func (a *API) routeAlertEvents(ctx context.Context, events []alertEvent, rules map[string]*store.ServerAlertRules, now time.Time) {
	if len(events) == 0 {
		return
	}
	var global []store.NotificationChannel
	globalLoaded := false
	notif := map[string]*store.ServerNotifications{}
	for _, e := range events {
		sid := ""
		if e.Alert.ServerID != nil {
			sid = *e.Alert.ServerID
		}
		if isSilenced(rules[sid], now) {
			continue
		}
		title, text := e.Alert.Title, e.Alert.Message
		if e.Resolved {
			title = "Resolved: " + e.Alert.Title
			text = "The condition has returned to normal."
		}
		n, ok := notif[sid]
		if !ok && sid != "" {
			if id, err := uuid.Parse(sid); err == nil {
				if got, err := a.store.GetServerNotifications(ctx, id); err == nil {
					n = got
				}
			}
			notif[sid] = n
		}
		if n != nil && !n.InheritGlobal && hasEnabledChannel(n.Channels) {
			if !channelWantsEvent(n.Events, e.Alert.Metric, e.Alert.Severity) {
				continue
			}
			for _, c := range n.Channels {
				if !c.Enabled {
					continue
				}
				if err := sendServerChannel(ctx, c, title, text, e.Alert, e.Resolved); err != nil {
					log.Printf("alerts: notify server %s via %s: %v", sid, c.Type, err)
				}
			}
			continue
		}
		if !globalLoaded {
			chs, err := a.store.ListNotificationChannels(ctx)
			if err != nil {
				log.Printf("alerts: channels: %v", err)
			}
			global, globalLoaded = chs, true
		}
		for _, c := range global {
			if !c.Enabled {
				continue
			}
			if _, err := sendNotification(ctx, c, title, text, e.Alert.Severity); err != nil {
				log.Printf("alerts: notify %s (%s): %v", c.Name, c.Type, err)
			}
		}
	}
}

// hasEnabledChannel reports whether a server has any usable custom channel.
// Servers with custom delivery but no enabled channel fall back to the
// global channels so alerts are never silently dropped.
func hasEnabledChannel(chs []store.ServerChannel) bool {
	for _, c := range chs {
		if c.Enabled {
			return true
		}
	}
	return false
}

// sendServerChannel delivers one alert to a per-server channel.
func sendServerChannel(ctx context.Context, c store.ServerChannel, title, message string, al store.Alert, resolved bool) error {
	cfg := c.Config
	text := fmt.Sprintf("[%s] %s\n%s", strings.ToUpper(al.Severity), title, message)
	switch c.Type {
	case "telegram":
		return postJSON(ctx, "https://api.telegram.org/bot"+cfg["bot_token"]+"/sendMessage", map[string]any{"chat_id": cfg["chat_id"], "text": text})
	case "discord":
		color := 0xEF4444
		if resolved {
			color = 0x22C55E
		} else if al.Severity != "critical" {
			color = 0xF59E0B
		}
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"embeds": []map[string]any{{
			"title": title, "description": message, "color": color, "timestamp": time.Now().UTC().Format(time.RFC3339)}}})
	case "slack":
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"text": text})
	case "webhook":
		event := "alert.raised"
		if resolved {
			event = "alert.resolved"
		}
		return postJSON(ctx, cfg["webhook_url"], map[string]any{"event": event, "alert_id": al.ID, "server_id": al.ServerID,
			"metric": al.Metric, "severity": al.Severity, "title": title, "message": message, "sent_at": time.Now().UTC()})
	case "email":
		mc := mailer.FromEnv()
		if !mc.Configured() {
			return errors.New("email delivery is not configured (SMTP)")
		}
		return mailer.Send(ctx, mc, mailer.ParseRecipients(cfg["emails"]), "[HostKit] "+title, text)
	case "pagerduty":
		action, sev := "trigger", "critical"
		if resolved {
			action = "resolve"
		}
		if al.Severity == "warning" {
			sev = "warning"
		}
		dedup := al.Metric
		if al.ServerID != nil {
			dedup = *al.ServerID + ":" + al.Metric
		}
		return postJSON(ctx, "https://events.pagerduty.com/v2/enqueue", map[string]any{"routing_key": cfg["routing_key"],
			"event_action": action, "dedup_key": dedup, "payload": map[string]any{"summary": title, "source": "hostkit", "severity": sev}})
	default:
		return errors.New("unsupported channel type " + c.Type)
	}
}
