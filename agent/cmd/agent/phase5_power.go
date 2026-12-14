package main

// Phase 5: reboot, shutdown and agent restart. Power operations only schedule
// the action and return immediately so the result reaches the API before the
// host goes down; the API verifies the reboot through heartbeats.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type powerParams struct {
	DelaySeconds int    `json:"delay_seconds"`
	Reason       string `json:"reason"`
}

func init() {
	handlers["system.reboot"] = runSystemReboot
	handlers["system.shutdown"] = runSystemShutdown
	handlers["system.cancel_shutdown"] = runSystemCancelShutdown
	handlers["agent.restart"] = runAgentRestart
}

func runSystemReboot(ctx context.Context, cfg Config, params json.RawMessage, p progressFn) (opResult, error) {
	return schedulePower(ctx, params, "-r", "reboot", p)
}

func runSystemShutdown(ctx context.Context, cfg Config, params json.RawMessage, p progressFn) (opResult, error) {
	return schedulePower(ctx, params, "-h", "poweroff", p)
}

func schedulePower(ctx context.Context, params json.RawMessage, flag, systemctlVerb string, progress progressFn) (opResult, error) {
	var p powerParams
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if p.DelaySeconds < 0 || p.DelaySeconds > 7*24*3600 {
		return opResult{}, errors.New("delay_seconds is out of range")
	}
	msg := strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, p.Reason)
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		msg = "Requested from Edge Dhibix"
	}
	at := time.Now().UTC().Add(time.Duration(p.DelaySeconds) * time.Second)
	progress(50, "scheduling")
	// shutdown(8) takes minutes ("+N"); "now" for immediate.
	when := "now"
	if p.DelaySeconds > 0 {
		mins := (p.DelaySeconds + 59) / 60
		when = fmt.Sprintf("+%d", mins)
		at = time.Now().UTC().Add(time.Duration(mins) * time.Minute)
	}
	if _, err := exec.LookPath("shutdown"); err == nil {
		if when == "now" {
			// Detach slightly so the result is reported before the host stops.
			go func() {
				time.Sleep(3 * time.Second)
				bctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				_, _ = runPriv(bctx, "shutdown", flag, "now", msg)
			}()
		} else if _, err := runPriv(ctx, "shutdown", flag, when, msg); err != nil {
			return opResult{}, err
		}
	} else if _, err := exec.LookPath("systemctl"); err == nil {
		if when != "now" {
			return opResult{}, errors.New("delayed power actions need shutdown(8), which is not available")
		}
		go func() {
			time.Sleep(3 * time.Second)
			bctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, _ = runPriv(bctx, "systemctl", systemctlVerb)
		}()
	} else {
		return opResult{}, errors.New("neither shutdown nor systemctl is available")
	}
	return opResult{
		Output: fmt.Sprintf("%s scheduled for %s", systemctlVerb, at.Format(time.RFC3339)),
		Result: map[string]any{"scheduled_for": at, "boot_time": bootTime(), "action": systemctlVerb},
	}, nil
}

func runSystemCancelShutdown(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if _, err := runPriv(ctx, "shutdown", "-c", "Cancelled from Edge Dhibix"); err != nil {
		return opResult{}, err
	}
	return opResult{Output: "scheduled shutdown cancelled", Result: map[string]any{"cancelled": true}}, nil
}

func runAgentRestart(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return opResult{}, errors.New("systemctl is not available; restart the agent manually")
	}
	go func() {
		time.Sleep(2 * time.Second)
		// Through the helper the restart runs in its own unit, so it is not
		// killed together with the agent's control group.
		bctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = runPriv(bctx, "systemctl", "restart", "edgicode-agent")
	}()
	return opResult{Output: "agent restart scheduled", Result: map[string]any{"restarting": true}}, nil
}

// bootTime reads btime from /proc/stat (zero when unavailable).
func bootTime() *time.Time {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "btime ") {
			var s int64
			if _, err := fmt.Sscanf(l, "btime %d", &s); err == nil {
				t := time.Unix(s, 0).UTC()
				return &t
			}
		}
	}
	return nil
}
