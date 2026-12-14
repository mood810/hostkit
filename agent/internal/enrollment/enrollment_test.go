package enrollment

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnrollSuccessAndSingleUse(t *testing.T) {
	const oneTimeTok = "ec_ott_test_one_time_secret_123"
	const issuedTok = "srv_tok_long_lived_999"
	const srvID = "11111111-2222-4333-8444-555555555555"

	used := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req enrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Token != oneTimeTok || used {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"enrollment token invalid or expired"}`))
			return
		}
		if req.Hostname == "" || req.Arch == "" || req.OS == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"missing host facts"}`))
			return
		}
		used = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"enrolled","server_id":"` + srvID + `","agent_token":"` + issuedTok + `"}`))
	}))
	defer srv.Close()

	facts := HostFacts{
		Hostname:     "web-01",
		OS:           "Ubuntu 24.04 LTS",
		Arch:         "amd64",
		MachineID:    "abcdef123456",
		MACAddresses: []string{"00:11:22:33:44:55"},
	}

	creds, err := Enroll(context.Background(), srv.Client(), srv.URL, oneTimeTok, facts)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if creds.ServerID != srvID || creds.AgentToken != issuedTok {
		t.Fatalf("unexpected credentials: %+v", creds)
	}

	// Second attempt with same one-time token must fail without leaking token.
	_, err = Enroll(context.Background(), srv.Client(), srv.URL, oneTimeTok, facts)
	if err == nil {
		t.Fatal("expected second enrollment with reused token to fail")
	}
	if strings.Contains(err.Error(), oneTimeTok) {
		t.Fatalf("error leaked enrollment token: %s", err.Error())
	}
}

func TestEnrollRejectsInsecureNonLoopbackHTTP(t *testing.T) {
	_, err := Enroll(context.Background(), nil, "http://dhibix-api.example.com", "tok", HostFacts{Hostname: "h", OS: "linux", Arch: "amd64"})
	if err == nil {
		t.Fatal("expected non-loopback HTTP API URL to be rejected")
	}
}
