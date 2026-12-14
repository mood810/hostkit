package main

// Phase 9 alert engine: every 30 seconds compare each server's latest
// telemetry and heartbeat against enabled alert rules, raise alerts for
// sustained breaches, auto-resolve recovered ones, raise alerts for failed
// backups and restore tests, and notify enabled channels of new alerts.

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/mood810/hostkit/server/go/internal/store"
)

const alertEvalInterval = 30 * time.Second

type alertEvaluator struct {
	mu sync.Mutex
	// breachSince records when server/metric first breached its rule.
	breachSince map[string]time.Time
	lastFailure time.Time
}

// compare applies a rule operator.
func compare(op string, v, threshold float64) bool {
	switch op {
	case "lt":
		return v < threshold
	case "eq":
		return v == threshold
	default:
		return v > threshold
	}
}

func pct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) / float64(total) * 100
}

func (a *API) startAlertEvaluator(ctx context.Context) {
	ev := &alertEvaluator{breachSince: map[string]time.Time{}, lastFailure: time.Now().Add(-alertEvalInterval)}
	t := time.NewTicker(alertEvalInterval)
	defer t.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 25*time.Second)
		if err := a.evaluateAlerts(c, ev, time.Now()); err != nil {
			log.Printf("alerts: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *API) evaluateAlerts(ctx context.Context, ev *alertEvaluator, now time.Time) error {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	rules, err := a.store.ListAlertRules(ctx)
	if err != nil {
		return err
	}
	byMetric := map[string][]store.AlertRule{}
	for _, r := range rules {
		if r.Enabled {
			byMetric[r.Metric] = append(byMetric[r.Metric], r)
		}
	}
	rows, err := a.db.QueryContext(ctx, `SELECT `+serverCols+` FROM servers`)
	if err != nil {
		return err
	}
	var servers []Server
	for rows.Next() {
		s, err := a.scanServer(rows)
		if err != nil {
			rows.Close()
			return err
		}
		servers = append(servers, s)
	}
	rows.Close()

	var created []store.Alert
	var events []alertEvent
	srvRules := a.loadServerRules(ctx, servers)
	resolve := func(serverID, metric string) {
		als, err := a.store.ResolveOpenAlerts(ctx, serverID, metric)
		if err != nil {
			log.Printf("alerts: resolve: %v", err)
			return
		}
		for _, al := range als {
			events = append(events, alertEvent{Alert: al, Resolved: true})
		}
	}
	raiseCustom := func(s Server, metric, severity string, value, threshold float64, title, msg string) {
		sid, v, th := s.ID, value, threshold
		al := store.Alert{ServerID: &sid, Metric: metric, Severity: severity, Title: title, Message: msg, Value: &v, Threshold: &th}
		ok, err := a.store.CreateAlert(ctx, &al)
		if err != nil {
			log.Printf("alerts: create: %v", err)
		} else if ok {
			al.ServerName = s.Name
			created = append(created, al)
		}
	}
	raise := func(s Server, rule store.AlertRule, value float64, title, msg string) {
		sid, rid, v, th := s.ID, rule.ID, value, rule.Threshold
		al := store.Alert{ServerID: &sid, RuleID: &rid, Metric: rule.Metric, Severity: rule.Severity, Title: title, Message: msg, Value: &v, Threshold: &th}
		ok, err := a.store.CreateAlert(ctx, &al)
		if err != nil {
			log.Printf("alerts: create: %v", err)
		} else if ok {
			al.ServerName = s.Name
			created = append(created, al)
		}
	}

	for _, s := range servers {
		if sr := srvRules[s.ID]; sr != nil && !sr.InheritGlobal {
			a.evalServerOverrides(ctx, ev, s, sr, now, raiseCustom, resolve)
			continue
		}
		// Agent offline: heartbeat age in seconds.
		// Servers whose agent never connected age from registration time,
		// so a dead-on-arrival enrollment still raises an alert.
		if rs := byMetric["agent_offline"]; len(rs) > 0 && !s.CreatedAt.IsZero() {
			ref, never := s.CreatedAt, s.LastSeen == nil
			if !never {
				ref = *s.LastSeen
			}
			age := now.Sub(ref).Seconds()
			breached := false
			for _, rule := range rs {
				if compare(rule.Operator, age, rule.Threshold) {
					breached = true
					msg := fmt.Sprintf("No heartbeat from %s for %.0fs (threshold %.0fs)", s.Name, age, rule.Threshold)
					if never {
						msg = fmt.Sprintf("The agent on %s has never connected (registered %.0fs ago)", s.Name, age)
					}
					raise(s, rule, age, "Agent offline on "+s.Name, msg)
					break
				}
			}
			if !breached {
				resolve(s.ID, "agent_offline")
			}
		}
		a.evaluateExtendedAlerts(ctx, ev, s, byMetric, now, raise, resolve)
		if len(byMetric["cpu"])+len(byMetric["memory"])+len(byMetric["disk"]) == 0 {
			continue
		}
		l, err := a.buildLatest(ctx, s.ID, serverState{LastSeen: s.LastSeen, Revoked: s.AgentDisconnected}, now)
		if err != nil || l.Stale {
			continue // no fresh telemetry: offline rule covers it
		}
		values := map[string]float64{
			"cpu":    l.CPUPercent,
			"memory": pct(l.MemoryUsedBytes, l.MemoryTotalBytes),
			"disk":   pct(l.DiskUsedBytes, l.DiskTotalBytes),
		}
		labels := map[string]string{"cpu": "CPU", "memory": "Memory", "disk": "Disk"}
		for metric, v := range values {
			breached := false
			for _, rule := range byMetric[metric] {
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
					raise(s, rule, v, fmt.Sprintf("High %s usage on %s", labels[metric], s.Name),
						fmt.Sprintf("%s usage %.1f%% exceeded threshold %.0f%%", labels[metric], v, rule.Threshold))
				}
			}
			if !breached {
				resolve(s.ID, metric)
			}
		}
	}

	// Failed backup jobs and restore tests since the last evaluation.
	names := map[string]string{}
	for _, s := range servers {
		names[s.ID] = s.Name
	}
	since := ev.lastFailure
	ev.lastFailure = now
	for kind, metric := range map[string]string{"backup": "backup_failure", "restore": "restore_failure", "maintenance": "maintenance_failure"} {
		rs := byMetric[metric]
		if len(rs) == 0 {
			continue
		}
		fails, err := a.store.RecentFailures(ctx, kind, since)
		if err != nil {
			log.Printf("alerts: %s failures: %v", kind, err)
			continue
		}
		for _, f := range fails {
			sid, rid := f.ServerID, rs[0].ID
			title := "Backup failed on " + names[f.ServerID]
			switch kind {
			case "restore":
				title = "Restore test failed on " + names[f.ServerID]
			case "maintenance":
				title = "Maintenance failed on " + names[f.ServerID]
			}
			msg := f.Error
			if msg == "" {
				msg = "job " + f.ID + " failed"
			}
			al := store.Alert{ServerID: &sid, RuleID: &rid, Metric: metric, Severity: rs[0].Severity, Title: title, Message: msg}
			if ok, err := a.store.CreateAlert(ctx, &al); err == nil && ok {
				created = append(created, al)
			}
		}
	}

	for _, al := range created {
		events = append(events, alertEvent{Alert: al})
	}
	a.routeAlertEvents(ctx, events, srvRules, now)
	a.escalateAlerts(ctx)
	return nil
}

// dispatchAlerts sends new alerts to every enabled notification channel.
func (a *API) dispatchAlerts(ctx context.Context, alerts []store.Alert) {
	chs, err := a.store.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("alerts: channels: %v", err)
		return
	}
	for _, c := range chs {
		if !c.Enabled {
			continue
		}
		for _, al := range alerts {
			if _, err := sendNotification(ctx, c, al.Title, al.Message, al.Severity); err != nil {
				log.Printf("alerts: notify %s (%s): %v", c.Name, c.Type, err)
			}
		}
	}
}
