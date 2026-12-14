package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestValidateBulk(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	cases := []struct {
		req bulkRequest
		ok  bool
	}{
		{bulkRequest{[]string{id}, "set_role", raw("database")}, true},
		{bulkRequest{[]string{id}, "set_role", raw("mainframe")}, false},
		{bulkRequest{[]string{id}, "add_tag", raw("eu-west")}, true},
		{bulkRequest{[]string{id}, "add_tag", raw("bad tag")}, false},
		{bulkRequest{[]string{id}, "set_environment", raw("staging")}, true},
		{bulkRequest{[]string{id}, "set_group", raw(nil)}, true},
		{bulkRequest{[]string{"nope"}, "set_role", raw("web")}, false},
		{bulkRequest{nil, "set_role", raw("web")}, false},
		{bulkRequest{[]string{id}, "reboot", raw("")}, false},
	}
	for i, c := range cases {
		_, _, _, err := validateBulk(c.req)
		if (err == nil) != c.ok {
			t.Errorf("case %d (%s): err=%v want ok=%v", i, c.req.Action, err, c.ok)
		}
	}
}

func TestCSVSafe(t *testing.T) {
	if csvSafe("=cmd()") != "'=cmd()" || csvSafe("user.login") != "user.login" {
		t.Fatal("csvSafe did not neutralise formulas")
	}
}

func TestPhase9BalanceIntegration(t *testing.T) {
	e := newIntegration(t)
	code, srv := e.do("POST", "/servers", map[string]any{"name": "db1", "kind": "linux", "host": "127.0.0.1"}, adminHdr())
	if code != 201 && code != 200 {
		t.Fatalf("create server: %d %v", code, srv)
	}
	id, _ := srv["id"].(string)
	if id == "" {
		if s, ok := srv["server"].(map[string]any); ok {
			id, _ = s["id"].(string)
		}
	}
	if id == "" {
		t.Fatalf("no server id in %v", srv)
	}

	for _, b := range []map[string]any{
		{"server_ids": []string{id}, "action": "set_role", "value": "database"},
		{"server_ids": []string{id}, "action": "add_tag", "value": "eu"},
		{"server_ids": []string{id}, "action": "add_tag", "value": "eu"},
		{"server_ids": []string{id}, "action": "add_tag", "value": "pci"},
		{"server_ids": []string{id}, "action": "remove_tag", "value": "pci"},
	} {
		if code, out := e.do("POST", "/fleet/bulk", b, adminHdr()); code != 200 || out["succeeded"].(float64) != 1 {
			t.Fatalf("bulk %v: %d %v", b, code, out)
		}
	}
	_, pl := e.do("GET", "/fleet/placements", nil, adminHdr())
	p := pl["placements"].([]any)[0].(map[string]any)
	if p["role"] != "database" || len(p["tags"].([]any)) != 1 || p["tags"].([]any)[0] != "eu" {
		t.Fatalf("placement after bulk: %v", p)
	}

	if code, out := e.do("GET", "/fleet/metrics/history?range=1h&server_ids="+id, nil, adminHdr()); code != 200 || out["series"].(map[string]any)[id] == nil {
		t.Fatalf("fleet history: %d %v", code, out)
	}

	var alertID string
	if err := e.db.QueryRow(`INSERT INTO alerts(server_id,metric,severity,title,message,created_at)
		VALUES($1,'cpu','warning','t','m',now()-interval '2 hours') RETURNING id`, id).Scan(&alertID); err != nil {
		t.Fatal(err)
	}
	if code, out := e.do("POST", "/alerts/"+alertID+"/assign", map[string]string{"assignee": "alice"}, adminHdr()); code != 200 {
		t.Fatalf("assign: %d %v", code, out)
	}
	esc, err := e.api.store.EscalateStaleAlerts(context.Background(), 30*time.Minute, 3)
	if err != nil || len(esc) != 1 || esc[0].EscalationLevel != 1 || esc[0].Severity != "critical" || esc[0].AssignedTo != "alice" {
		t.Fatalf("escalate: %v %+v", err, esc)
	}
	// Just escalated: not again until the interval passes.
	if esc, _ := e.api.store.EscalateStaleAlerts(context.Background(), 30*time.Minute, 3); len(esc) != 0 {
		t.Fatalf("re-escalated too early: %+v", esc)
	}

	if code, out := e.do("POST", "/alert-rules", map[string]any{"name": "cert", "metric": "certificate_expiry", "operator": "lt", "threshold": 10, "duration_seconds": 0, "severity": "warning", "enabled": true}, adminHdr()); code != 200 && code != 201 {
		t.Fatalf("cert rule: %d %v", code, out)
	}
	if code, _ := e.do("GET", "/audit/export?format=json", nil, adminHdr()); code != 200 {
		t.Fatalf("export: %d", code)
	}
	if code, _ := e.do("GET", "/audit/export?format=xml", nil, adminHdr()); code != 400 {
		t.Fatalf("export bad format: %d", code)
	}
}
