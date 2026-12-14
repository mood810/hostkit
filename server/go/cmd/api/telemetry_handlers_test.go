package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mood810/hostkit/server/go/internal/version"
)

// These cases are rejected before any database lookup, so a nil store is fine.
func TestAuthenticateAgentRejectsWithoutDB(t *testing.T) {
	a := &API{pepper: "p"}
	id := "0a4eb9c6-4020-43b1-bac1-f7b365d0ec44"
	other := "1b4eb9c6-4020-43b1-bac1-f7b365d0ec44"
	cases := []struct {
		name, token, header, body string
	}{
		{"missing token", "", id, id},
		{"header/body server mismatch", "tok", other, id},
		{"invalid server id", "tok", "", "not-a-uuid"},
		{"no server id at all", "tok", "", ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/api/v1/agents/heartbeat", nil)
		if c.token != "" {
			r.Header.Set("X-Agent-Token", c.token)
		}
		if c.header != "" {
			r.Header.Set("X-Server-ID", c.header)
		}
		if _, ok := a.authenticateAgent(r, c.body); ok {
			t.Errorf("%s: expected rejection", c.name)
		}
	}
}

func TestParseTimeParam(t *testing.T) {
	if v, err := parseTimeParam(""); v != nil || err != nil {
		t.Fatal("empty should be nil")
	}
	if _, err := parseTimeParam("yesterday"); err == nil {
		t.Fatal("expected error for non-RFC3339")
	}
	if v, err := parseTimeParam("2026-11-02T10:00:00Z"); err != nil || v.Hour() != 10 {
		t.Fatalf("parse failed: %v", err)
	}
}

func TestVersionEndpoints(t *testing.T) {
	a := &API{}
	srv := httptest.NewServer(a.routes())
	defer srv.Close()
	for _, path := range []string{"/healthz", "/api/v1/version"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.NewDecoder(res.Body).Decode(&body)
		res.Body.Close()
		if res.StatusCode != 200 || body["version"] != version.Version {
			t.Fatalf("%s: %d %v", path, res.StatusCode, body)
		}
	}
}
