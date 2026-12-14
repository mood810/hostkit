package main

import (
	"net/url"
	"testing"

	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/store"
)

func TestParseAuditFilter(t *testing.T) {
	op := "6f1d3b8a-1c2e-4f5a-9b7c-0d1e2f3a4b5c"
	f, err := parseAuditFilter(url.Values{"operation_id": {op}, "action_prefix": {"operation."}, "limit": {"25"}, "before": {"900"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.OperationID != op || f.ActionPrefix != "operation." || f.Limit != 25 || f.BeforeID != 900 {
		t.Fatalf("unexpected filter %+v", f)
	}
	if f, err := parseAuditFilter(url.Values{}); err != nil || f.Limit != 0 || f.BeforeID != 0 {
		t.Fatalf("empty query: %+v %v", f, err)
	}
}

func TestParseAuditFilterRejectsBadInput(t *testing.T) {
	for name, q := range map[string]url.Values{
		"limit zero":      {"limit": {"0"}},
		"limit too big":   {"limit": {"201"}},
		"limit not int":   {"limit": {"ten"}},
		"negative cursor": {"before": {"-1"}},
		"bad cursor":      {"before": {"abc"}},
		"bad op id":       {"operation_id": {"not-a-uuid"}},
		"long prefix":     {"action_prefix": {string(make([]byte, 65))}},
	} {
		if _, err := parseAuditFilter(q); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestUnavailableReason(t *testing.T) {
	ping, ok := operations.Lookup("agent.ping")
	if !ok {
		t.Fatal("agent.ping definition not registered")
	}
	caps := &operations.Capabilities{Operations: []string{"agent.ping"}}
	cases := []struct {
		name string
		st   store.AgentOperationsState
		want bool
	}{
		{"revoked", store.AgentOperationsState{Revoked: true, Capabilities: caps}, true},
		{"never connected", store.AgentOperationsState{}, true},
		{"unsupported", store.AgentOperationsState{Capabilities: &operations.Capabilities{}}, true},
		{"ok", store.AgentOperationsState{Capabilities: caps}, false},
	}
	for _, c := range cases {
		if got := unavailableReason(c.st, ping) != ""; got != c.want {
			t.Errorf("%s: unavailable=%v want %v", c.name, got, c.want)
		}
	}
}

func TestRoleMayRun(t *testing.T) {
	ro := operations.Definition{Type: "file.list", ReadOnly: true}
	rw := operations.Definition{Type: "file.delete"}
	cases := []struct {
		role string
		def  operations.Definition
		want bool
	}{
		{"admin", rw, true}, {"operator", rw, true}, {"viewer", rw, false},
		{"viewer", ro, true}, {"", rw, false}, {"unknown", rw, false},
	}
	for _, c := range cases {
		if got := roleMayRun(c.role, c.def); got != c.want {
			t.Errorf("roleMayRun(%q, %s) = %v, want %v", c.role, c.def.Type, got, c.want)
		}
	}
}
