package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mood810/hostkit/server/go/internal/sshbroker"
)

func TestValidateSSHInput(t *testing.T) {
	in := sshConfigInput{Host: "  203.0.113.10 ", Username: " root ", AuthMethod: "password", Secret: "pw"}
	if err := validateSSHInput(&in); err != nil {
		t.Fatal(err)
	}
	if in.Host != "203.0.113.10" || in.Username != "root" || in.Port != 22 {
		t.Fatalf("not normalised: %+v", in)
	}
}

func TestValidateSSHInputRejects(t *testing.T) {
	ok := sshConfigInput{Host: "h", Port: 22, Username: "u", AuthMethod: "password"}
	for name, mut := range map[string]func(*sshConfigInput){
		"empty host":     func(i *sshConfigInput) { i.Host = "" },
		"host with at":   func(i *sshConfigInput) { i.Host = "root@h" },
		"host with path": func(i *sshConfigInput) { i.Host = "h/x" },
		"long host":      func(i *sshConfigInput) { i.Host = strings.Repeat("a", 254) },
		"port low":       func(i *sshConfigInput) { i.Port = -1 },
		"port high":      func(i *sshConfigInput) { i.Port = 65536 },
		"empty user":     func(i *sshConfigInput) { i.Username = "" },
		"user colon":     func(i *sshConfigInput) { i.Username = "a:b" },
		"long user":      func(i *sshConfigInput) { i.Username = strings.Repeat("u", 65) },
		"bad method":     func(i *sshConfigInput) { i.AuthMethod = "agent" },
		"huge secret":    func(i *sshConfigInput) { i.Secret = strings.Repeat("x", maxCredentialBytes+1) },
	} {
		in := ok
		mut(&in)
		if err := validateSSHInput(&in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestTerminalRoles(t *testing.T) {
	cases := []struct {
		role         string
		manage, open bool
	}{{"admin", true, true}, {"operator", false, true}, {"viewer", false, false}, {"", false, false}}
	for _, c := range cases {
		if mayManageSSH(c.role) != c.manage || mayOpenTerminal(c.role) != c.open {
			t.Errorf("role %q: manage=%v open=%v", c.role, mayManageSSH(c.role), mayOpenTerminal(c.role))
		}
	}
}

func reqAs(role string) *http.Request {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/servers/x/ssh", strings.NewReader("{}"))
	if role != "" {
		r = r.WithContext(context.WithValue(r.Context(), userContextKey, &AuthUser{Role: role}))
	}
	return r
}

func TestCallerRole(t *testing.T) {
	if callerRole(reqAs("")) != "admin" {
		t.Fatal("static token caller must be admin")
	}
	if callerRole(reqAs("viewer")) != "viewer" {
		t.Fatal("session role not used")
	}
}

// Role checks must reject before touching the database or credentials.
func TestSSHHandlersEnforceRoles(t *testing.T) {
	a := &API{}
	a.initTerminal()
	for name, h := range map[string]http.HandlerFunc{
		"put":     a.putSSHConfig,
		"delete":  a.deleteSSHConfig,
		"trust":   a.trustSSHHostKey,
		"untrust": a.untrustSSHHostKey,
	} {
		w := httptest.NewRecorder()
		h(w, reqAs("operator"))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s as operator: got %d, want 403", name, w.Code)
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"test":   a.testSSH,
		"ticket": a.createTerminalTicket,
	} {
		w := httptest.NewRecorder()
		h(w, reqAs("viewer"))
		if w.Code != http.StatusForbidden {
			t.Errorf("%s as viewer: got %d, want 403", name, w.Code)
		}
	}
}

func TestSealerOrErrorWithoutKey(t *testing.T) {
	t.Setenv("SSH_CREDENTIAL_KEY", "")
	a := &API{}
	a.initTerminal()
	w := httptest.NewRecorder()
	if a.sealerOrError(w) != nil || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without key, got %d", w.Code)
	}
}

func TestTermManagerLimits(t *testing.T) {
	m := newTermManager()
	l := terminalLimits{PerUser: 2, PerServer: 3}
	add := func(id, srv, actor string) error {
		return m.reserve(&liveSession{id: id, serverID: srv, actor: actor}, l)
	}
	if add("1", "s1", "alice") != nil || add("2", "s1", "alice") != nil {
		t.Fatal("first two sessions should fit")
	}
	if err := add("3", "s2", "alice"); err == nil || !strings.Contains(err.Error(), "your account") {
		t.Fatalf("per-user limit not enforced: %v", err)
	}
	if add("3", "s1", "bob") != nil {
		t.Fatal("bob should fit")
	}
	if err := add("4", "s1", "carol"); err == nil || !strings.Contains(err.Error(), "this server") {
		t.Fatalf("per-server limit not enforced: %v", err)
	}
	if m.countServer("s1") != 3 || !m.isLive("2") {
		t.Fatal("bad accounting")
	}
	m.release("2")
	if m.isLive("2") || add("4", "s1", "carol") != nil {
		t.Fatal("release should free a slot")
	}
}

func TestByteBucket(t *testing.T) {
	now := time.Now()
	b := newByteBucket(100, 200)
	b.last = now
	if !b.take(200, now) {
		t.Fatal("burst should be allowed")
	}
	if b.take(1, now) {
		t.Fatal("bucket should be empty")
	}
	if !b.take(100, now.Add(time.Second)) {
		t.Fatal("bucket should refill at rate")
	}
	if b.take(50, now.Add(time.Second)) {
		t.Fatal("refill must not exceed elapsed time")
	}
	if !b.take(200, now.Add(time.Hour)) || b.take(1, now.Add(time.Hour)) {
		t.Fatal("refill must be capped at burst")
	}
}

func TestTerminalLimitsFromEnv(t *testing.T) {
	for _, k := range []string{"TERMINAL_MAX_SESSIONS_PER_USER", "TERMINAL_MAX_SESSIONS_PER_SERVER", "TERMINAL_IDLE_TIMEOUT", "TERMINAL_MAX_DURATION", "TERMINAL_MAX_OUTPUT_BYTES"} {
		t.Setenv(k, "")
	}
	d := terminalLimitsFromEnv()
	if d.PerUser != 4 || d.PerServer != 8 || d.Idle != 15*time.Minute || d.MaxDuration != 8*time.Hour || d.IdleSeconds != 900 {
		t.Fatalf("bad defaults %+v", d)
	}
	t.Setenv("TERMINAL_MAX_SESSIONS_PER_USER", "2")
	t.Setenv("TERMINAL_IDLE_TIMEOUT", "5m")
	t.Setenv("TERMINAL_MAX_SESSIONS_PER_SERVER", "-3")
	l := terminalLimitsFromEnv()
	if l.PerUser != 2 || l.Idle != 5*time.Minute || l.IdleSeconds != 300 || l.PerServer != 8 {
		t.Fatalf("bad overrides %+v", l)
	}
}

func TestWSOriginPatterns(t *testing.T) {
	t.Setenv("CORS_ORIGINS", "https://your-domain.com, *, ,http://localhost:3000")
	got := wsOriginPatterns()
	if len(got) != 2 || got[0] != "your-domain.com" || got[1] != "localhost:3000" {
		t.Fatalf("got %v", got)
	}
	t.Setenv("CORS_ORIGINS", "*")
	if got := wsOriginPatterns(); len(got) != 2 || got[0] != "localhost:*" {
		t.Fatalf("wildcard must not allow every origin: %v", got)
	}
	t.Setenv("CORS_ORIGINS", "")
	prod := terminalWSOriginPatterns()
	if !slices.Contains(prod, "your-domain.com") || !slices.Contains(prod, "admin-your-domain.com") {
		t.Fatalf("production WebSocket hosts missing: %v", prod)
	}
}

func TestNewTicketUnique(t *testing.T) {
	a, err := newTicket()
	b, _ := newTicket()
	if err != nil || len(a) != 64 || a == b {
		t.Fatalf("bad tickets %q %q %v", a, b, err)
	}
}

func TestSSHErrorMessage(t *testing.T) {
	if m := sshErrorMessage(&sshbroker.HostKeyMismatchError{Want: "A", Got: "B"}); !strings.HasPrefix(m, "HOST KEY MISMATCH") {
		t.Fatal(m)
	}
	if m := sshErrorMessage(sshbroker.ErrHostKeyNotTrusted); m != sshbroker.ErrHostKeyNotTrusted.Error() {
		t.Fatal(m)
	}
	if m := sshErrorMessage(errors.New("ssh: unable to authenticate, attempted methods [none password]")); m != "SSH authentication failed for the configured user" {
		t.Fatal(m)
	}
	if m := sshErrorMessage(errors.New("dial tcp: timeout")); !strings.HasPrefix(m, "SSH connection failed") {
		t.Fatal(m)
	}
}

func TestTruncate(t *testing.T) {
	if truncate("abcdef", 3) != "abc" || truncate("ab", 3) != "ab" {
		t.Fatal("truncate")
	}
}
