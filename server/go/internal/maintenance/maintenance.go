// Package maintenance holds the pure logic of Phase 6 scheduled maintenance:
// recurrence expansion on local wall-clock time and the catalog of plan
// steps, each mapped onto an allowlisted agent operation.
package maintenance

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // timezone database for servers without /usr/share/zoneinfo

	"github.com/mood810/hostkit/server/go/internal/operations"
)

// Recurrence values.
const (
	None    = "none"
	Daily   = "daily"
	Weekly  = "weekly"
	Monthly = "monthly"
)

// Limits.
const (
	MaxDuration  = 72 * time.Hour
	MinDuration  = 5 * time.Minute
	MaxSteps     = 20
	MaxTitle     = 200
	MaxText      = 8000
	MaxTargets   = 500
	maxExpansion = 5000
)

// Window is the scheduling subset needed to expand occurrences.
type Window struct {
	Start, End time.Time
	Timezone   string
	Recurrence string
	Until      *time.Time
}

// Occurrence is one concrete [Start, End) interval.
type Occurrence struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// ParseLocal converts a wall-clock "YYYY-MM-DDTHH:MM" in tz to an instant.
func ParseLocal(s, tz string) (time.Time, error) {
	loc, err := time.LoadLocation(tz)
	if err != nil || tz == "" || strings.EqualFold(tz, "local") {
		return time.Time{}, fmt.Errorf("unknown timezone %q", tz)
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid local time %q (expected YYYY-MM-DDTHH:MM)", s)
}

// Validate checks the schedule fields.
func (w Window) Validate() error {
	if _, err := time.LoadLocation(w.Timezone); err != nil || w.Timezone == "" {
		return fmt.Errorf("unknown timezone %q", w.Timezone)
	}
	d := w.End.Sub(w.Start)
	if d < MinDuration || d > MaxDuration {
		return fmt.Errorf("a maintenance window must last between %v and %v", MinDuration, MaxDuration)
	}
	switch w.Recurrence {
	case None, Daily, Weekly, Monthly:
	default:
		return errors.New("recurrence must be none, daily, weekly or monthly")
	}
	if w.Recurrence == Daily && d > 24*time.Hour || w.Recurrence == Weekly && d > 7*24*time.Hour {
		return errors.New("a recurring window cannot be longer than its repeat interval")
	}
	if w.Until != nil && w.Recurrence != None && !w.Until.After(w.Start) {
		return errors.New("repeat-until must be after the first start")
	}
	return nil
}

// nth returns the k-th occurrence start (k=0 is the first), computed on the
// window's local calendar so recurrences keep their wall-clock time across
// DST changes. Monthly recurrences on days 29-31 clamp to the month's end.
func (w Window) nth(loc *time.Location, k int) time.Time {
	s := w.Start.In(loc)
	switch w.Recurrence {
	case Daily:
		return time.Date(s.Year(), s.Month(), s.Day()+k, s.Hour(), s.Minute(), s.Second(), 0, loc)
	case Weekly:
		return time.Date(s.Year(), s.Month(), s.Day()+7*k, s.Hour(), s.Minute(), s.Second(), 0, loc)
	case Monthly:
		first := time.Date(s.Year(), s.Month()+time.Month(k), 1, s.Hour(), s.Minute(), s.Second(), 0, loc)
		last := first.AddDate(0, 1, -1).Day()
		day := s.Day()
		if day > last {
			day = last
		}
		return time.Date(first.Year(), first.Month(), day, s.Hour(), s.Minute(), s.Second(), 0, loc)
	}
	return s
}

// Occurrences returns occurrences overlapping [from, to), at most limit.
func (w Window) Occurrences(from, to time.Time, limit int) []Occurrence {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		loc = time.UTC
	}
	d := w.End.Sub(w.Start)
	var out []Occurrence
	for k := 0; k < maxExpansion && len(out) < limit; k++ {
		s := w.nth(loc, k).UTC()
		if w.Recurrence == None && k > 0 {
			break
		}
		if w.Until != nil && s.After(*w.Until) {
			break
		}
		if !s.Before(to) {
			break
		}
		if e := s.Add(d); e.After(from) {
			out = append(out, Occurrence{Start: s, End: e})
		}
	}
	return out
}

// Step is one action in a maintenance plan, applied to every target server.
type Step struct {
	Kind string `json:"kind"`
	// Kind-specific fields.
	Unit         string          `json:"unit,omitempty"`          // service_restart
	Image        string          `json:"image,omitempty"`         // docker_update
	Container    string          `json:"container,omitempty"`     // docker_update (optional restart)
	Packages     []string        `json:"packages,omitempty"`      // os_updates (empty = all)
	JournalDays  int             `json:"journal_days,omitempty"`  // disk_cleanup
	DockerPrune  bool            `json:"docker_prune,omitempty"`  // disk_cleanup
	Operation    string          `json:"operation,omitempty"`     // custom
	Params       json.RawMessage `json:"params,omitempty"`        // custom
	Note         string          `json:"note,omitempty"`
}

// Kind describes a step kind for the dashboard.
type Kind struct {
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
}

// Kinds is the step catalog shown to administrators.
func Kinds() []Kind {
	return []Kind{
		{"reboot", "Scheduled reboot", "Reboots the server and waits until the agent reconnects with a new boot time.", true, ""},
		{"os_updates", "Operating system updates", "Upgrades all packages (or the listed ones) with the server's package manager.", true, ""},
		{"service_restart", "Service restart", "Restarts a systemd service.", true, ""},
		{"docker_update", "Docker update", "Pulls the latest version of an image and optionally restarts a container.", true, ""},
		{"disk_cleanup", "Disk cleanup", "Cleans the package cache, vacuums old journal logs and optionally prunes unused Docker data.", true, ""},
		{"backup", "Backup creation", "Runs a backup policy and waits for it before other steps run.", true, ""},
		{"health_check", "Health check", "Checks that the agent answers and the server reports online.", true, ""},
		{"custom", "Custom approved operation", "Runs any allowlisted agent operation with validated parameters.", true, ""},
	}
}

// Action is a concrete operation a step expands to. A docker_update with a
// container expands to two actions.
type Action struct {
	Label  string          `json:"label"`
	Type   string          `json:"type"`
	Params json.RawMessage `json:"params"`
	// Verify marks steps whose success needs extra checks after the
	// operation succeeds ("reboot" waits for a new boot; "health" for online).
	Verify string `json:"verify,omitempty"`
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// Expand validates a step and returns the operations it runs.
func (s Step) Expand(title string) ([]Action, error) {
	reason := "Maintenance: " + title
	if len([]rune(reason)) > operations.MaxReasonLen {
		reason = string([]rune(reason)[:operations.MaxReasonLen])
	}
	var acts []Action
	switch s.Kind {
	case "reboot":
		acts = []Action{{Label: "Reboot", Type: "system.reboot", Params: raw(map[string]any{"delay_seconds": 0, "reason": reason}), Verify: "reboot"}}
	case "os_updates":
		acts = []Action{{Label: "Operating system updates", Type: "package.upgrade", Params: raw(map[string]any{"packages": nonNil(s.Packages)})}}
	case "service_restart":
		if strings.TrimSpace(s.Unit) == "" {
			return nil, errors.New("service restart needs a service name")
		}
		acts = []Action{{Label: "Restart " + s.Unit, Type: "service.action", Params: raw(map[string]any{"unit": s.Unit, "action": "restart"})}}
	case "docker_update":
		if strings.TrimSpace(s.Image) == "" {
			return nil, errors.New("docker update needs an image")
		}
		acts = []Action{{Label: "Pull " + s.Image, Type: "docker.image_pull", Params: raw(map[string]any{"image": s.Image})}}
		if c := strings.TrimSpace(s.Container); c != "" {
			acts = append(acts, Action{Label: "Restart container " + c, Type: "docker.action", Params: raw(map[string]any{"id": c, "action": "restart"})})
		}
	case "disk_cleanup":
		days := s.JournalDays
		if days == 0 {
			days = 14
		}
		acts = []Action{{Label: "Disk cleanup", Type: "system.disk_cleanup", Params: raw(map[string]any{"journal_days": days, "package_cache": true, "docker_prune": s.DockerPrune})}}
	case "health_check":
		acts = []Action{{Label: "Health check", Type: "agent.ping", Params: raw(map[string]any{}), Verify: "health"}}
	case "custom":
		if s.Operation == "" {
			return nil, errors.New("custom step needs an operation type")
		}
		p := s.Params
		if len(p) == 0 {
			p = json.RawMessage(`{}`)
		}
		acts = []Action{{Label: s.Operation, Type: s.Operation, Params: p}}
	case "backup":
		// Operation holds the backup policy id; the maintenance engine queues it.
		if strings.TrimSpace(s.Operation) == "" {
			return nil, errors.New("backup step needs a backup policy")
		}
		return []Action{{Label: "Backup (policy " + s.Operation + ")", Type: "backup.policy", Params: raw(map[string]any{"policy_id": s.Operation}), Verify: "backup"}}, nil
	default:
		return nil, fmt.Errorf("unknown step kind %q", s.Kind)
	}
	for i, a := range acts {
		req, _, err := operations.Validate(a.Type, a.Params, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.Label, err)
		}
		acts[i].Params = req.Params
	}
	return acts, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Definitions returns the operation definitions a plan runs, for permission
// and confirmation checks.
func Definitions(steps []Step, title string) ([]operations.Definition, error) {
	if len(steps) == 0 {
		return nil, errors.New("add at least one maintenance step")
	}
	if len(steps) > MaxSteps {
		return nil, fmt.Errorf("at most %d steps per plan", MaxSteps)
	}
	var defs []operations.Definition
	for i, s := range steps {
		acts, err := s.Expand(title)
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		for _, a := range acts {
			_, d, _ := operations.Validate(a.Type, a.Params, 0)
			defs = append(defs, d)
		}
	}
	return defs, nil
}
