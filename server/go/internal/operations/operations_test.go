package operations

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTransitions(t *testing.T) {
	allowed := map[Status][]Status{
		Queued:  {Pending, Cancelled, TimedOut, Failed},
		Pending: {Running, Succeeded, Failed, Cancelled, TimedOut},
		Running: {Running, Succeeded, Failed, Cancelled, TimedOut},
	}
	for _, from := range AllStatuses {
		for _, to := range AllStatuses {
			want := false
			for _, a := range allowed[from] {
				if a == to {
					want = true
				}
			}
			if got := CanTransition(from, to); got != want {
				t.Errorf("%s -> %s: got %v want %v", from, to, got, want)
			}
		}
	}
	// Terminal states never move.
	for _, s := range []Status{Succeeded, Failed, Cancelled, TimedOut} {
		if !s.Terminal() || s.Active() {
			t.Errorf("%s must be terminal", s)
		}
	}
	if Queued.AgentReportable() || Pending.AgentReportable() || !Running.AgentReportable() {
		t.Error("only the API may set queued/pending")
	}
}

func TestValidate(t *testing.T) {
	r, d, err := Validate("agent.ping", nil, 0)
	if err != nil || string(r.Params) != "{}" || r.Timeout != d.DefaultTimeout {
		t.Fatalf("ping defaults: %v %s %v", err, r.Params, r.Timeout)
	}
	r, _, err = Validate("agent.ping", json.RawMessage(`{"message":"hello"}`), 60)
	if err != nil || string(r.Params) != `{"message":"hello"}` || r.Timeout != time.Minute {
		t.Fatalf("ping with params: %v %s %v", err, r.Params, r.Timeout)
	}
	cases := []struct {
		name, typ, params string
		timeout           int
		want              error
	}{
		{"unknown type", "shell.exec", "", 0, ErrUnknownType},
		{"unknown field", "agent.ping", `{"cmd":"rm -rf /"}`, 0, ErrParams},
		{"control chars", "agent.ping", `{"message":"a\u0000b"}`, 0, ErrParams},
		{"too long", "agent.ping", `{"message":"` + strings.Repeat("x", 65) + `"}`, 0, ErrParams},
		{"trailing data", "agent.ping", `{"message":"a"}{}`, 0, ErrParams},
		{"no params allowed", "system.inventory", `{"x":1}`, 0, ErrParams},
		{"timeout too long", "agent.ping", "", 3600, ErrParams},
		{"timeout too short", "agent.ping", "", 1, ErrParams},
		{"negative timeout", "agent.ping", "", -5, ErrParams},
		{"huge params", "agent.ping", `{"message":"` + strings.Repeat("x", MaxParams) + `"}`, 0, ErrParams},
	}
	for _, c := range cases {
		if _, _, err := Validate(c.typ, json.RawMessage(c.params), c.timeout); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
	if _, _, err := Validate("system.inventory", json.RawMessage(`{}`), 0); err != nil {
		t.Fatal(err)
	}
}

func TestDefinitionsAreSafe(t *testing.T) {
	defs := Definitions()
	if len(defs) == 0 {
		t.Fatal("empty registry")
	}
	for _, d := range defs {
		if !opTypePattern.MatchString(d.Type) || d.validate == nil || d.DefaultTimeout <= 0 || d.MaxTimeout < d.DefaultTimeout {
			t.Errorf("bad definition %+v", d)
		}
		if strings.Contains(d.Type, "exec") || strings.Contains(d.Type, "shell") {
			t.Errorf("generic command execution must not be an operation: %s", d.Type)
		}
	}
}

func TestCapabilitiesNormalize(t *testing.T) {
	c := Capabilities{ProtocolVersion: 1, AgentVersion: "0.5.0\x00", Operations: []string{"system.inventory", "agent.ping", "agent.ping"},
		Host: HostFacts{OSPrettyName: "Ubuntu\n24.04", Tools: []string{"systemctl", "", "docker"}}}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Operations, ",") != "agent.ping,system.inventory" || c.AgentVersion != "0.5.0" || c.Host.OSPrettyName != "Ubuntu24.04" {
		t.Fatalf("normalize: %+v", c)
	}
	if strings.Join(c.Host.Tools, ",") != "docker,systemctl" || c.Host.Firewalls == nil {
		t.Fatalf("lists: %+v", c.Host)
	}
	if !c.Supports("agent.ping") || c.Supports("files.list") {
		t.Fatal("supports")
	}
	for name, bad := range map[string]Capabilities{
		"protocol 0":    {ProtocolVersion: 0},
		"protocol 99":   {ProtocolVersion: 99},
		"bad op name":   {ProtocolVersion: 1, Operations: []string{"rm -rf"}},
		"no namespace":  {ProtocolVersion: 1, Operations: []string{"ping"}},
		"max conc":      {ProtocolVersion: 1, MaxConcurrent: 1000},
		"too many ops":  {ProtocolVersion: 1, Operations: make([]string, 129)},
		"tools too big": {ProtocolVersion: 1, Host: HostFacts{Tools: make([]string, 65)}},
	} {
		if err := bad.Normalize(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestReportValidate(t *testing.T) {
	p := func(n int) *int { return &n }
	ok := []Report{
		{Status: Running, Progress: p(10), Message: "started"},
		{Status: Succeeded, Result: json.RawMessage(`{"a":1}`), Output: "done"},
		{Status: Failed, Error: "boom"},
		{Status: Cancelled},
		{Status: TimedOut, Error: "deadline"},
		{Status: Succeeded, Result: json.RawMessage(`null`)},
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []Report{
		{Status: Queued},
		{Status: Pending},
		{Status: "exploded"},
		{Status: Running, Progress: p(101)},
		{Status: Failed},
		{Status: Succeeded, Result: json.RawMessage(`[1,2]`)},
		{Status: Succeeded, Result: json.RawMessage(`{"a":`)},
		{Status: Running, Message: strings.Repeat("m", MaxMessage+1)},
		{Status: Succeeded, Output: strings.Repeat("o", MaxOutputSummary+1)},
	}
	for _, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("expected rejection: status=%s", r.Status)
		}
	}
}

func TestParseStatus(t *testing.T) {
	if s, ok := ParseStatus("timed_out"); !ok || s != TimedOut {
		t.Fatal("timed_out")
	}
	if _, ok := ParseStatus("done"); ok {
		t.Fatal("unknown status accepted")
	}
}
