package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidAssignment(t *testing.T) {
	ok := assignment{ID: "a", Type: "agent.ping", TimeoutSeconds: 30}
	if err := validAssignment(ok); err != nil {
		t.Fatalf("valid assignment rejected: %v", err)
	}
	bad := []assignment{
		{Type: "shell.exec", TimeoutSeconds: 30},
		{Type: "agent.ping", TimeoutSeconds: 0},
		{Type: "agent.ping", TimeoutSeconds: 3601},
		{Type: "agent.ping", TimeoutSeconds: 30, Params: json.RawMessage(strings.Repeat("x", 16<<10+1))},
	}
	for i, a := range bad {
		if err := validAssignment(a); err == nil {
			t.Errorf("case %d: expected rejection", i)
		}
	}
}

func TestLimitKeepsValidUTF8(t *testing.T) {
	s := strings.Repeat("é", 10) // 2 bytes each
	got := limit(s, 5)
	if len(got) > 5 || !utf8.ValidString(got) {
		t.Fatalf("limit produced %q", got)
	}
	if limit("short", 100) != "short" {
		t.Fatal("short string altered")
	}
}

func TestClamp(t *testing.T) {
	for in, want := range map[int]int{-5: 0, 0: 0, 50: 50, 100: 100, 150: 100} {
		if got := clamp(in); got != want {
			t.Errorf("clamp(%d)=%d want %d", in, got, want)
		}
	}
}

func TestRunPing(t *testing.T) {
	res, err := runPing(context.Background(), Config{}, json.RawMessage(`{"message":"hi"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "pong") || !strings.HasSuffix(res.Output, ": hi") {
		t.Fatalf("unexpected output %q", res.Output)
	}
	if _, err := runPing(context.Background(), Config{}, json.RawMessage(`{"cmd":"rm"}`), nil); err == nil {
		t.Fatal("unknown parameter accepted")
	}
	if _, err := runPing(context.Background(), Config{}, json.RawMessage(`{"message":"`+strings.Repeat("a", 65)+`"}`), nil); err == nil {
		t.Fatal("long message accepted")
	}
}

func TestRunInventoryRejectsParams(t *testing.T) {
	if _, err := runInventory(context.Background(), Config{}, json.RawMessage(`{"x":1}`), func(int, string) {}); err == nil {
		t.Fatal("parameters accepted")
	}
}

func TestRunInventoryReadsHostRoot(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"), 0o644)
	var steps []int
	res, err := runInventory(context.Background(), Config{HostRoot: root}, nil, func(p int, _ string) { steps = append(steps, p) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "Ubuntu 24.04 LTS") {
		t.Fatalf("OS not detected: %q", res.Output)
	}
	if len(steps) == 0 {
		t.Fatal("no progress reported")
	}
}

func TestParseOSRelease(t *testing.T) {
	m := parseOSRelease(strings.NewReader("# comment\nID=debian\nPRETTY_NAME='Debian 12'\n\nbroken\n"))
	if m["ID"] != "debian" || m["PRETTY_NAME"] != "Debian 12" || len(m) != 2 {
		t.Fatalf("unexpected %v", m)
	}
}

// fakeAPI records reports sent by the runner.
type fakeAPI struct {
	mu      sync.Mutex
	reports []opReport
	cancel  bool
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "tok" || r.Header.Get("X-Server-ID") != "srv" {
			t.Errorf("missing agent credentials")
		}
		var rep opReport
		json.NewDecoder(r.Body).Decode(&rep)
		f.mu.Lock()
		f.reports = append(f.reports, rep)
		cancel := f.cancel
		f.mu.Unlock()
		json.NewEncoder(w).Encode(reportResponse{CancelRequested: cancel})
	})
}

func TestExecutePingReportsProgressAndSucceeds(t *testing.T) {
	f := &fakeAPI{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	r := newRunner(Config{API: srv.URL, Token: "tok", ServerID: "srv"})
	final := r.execute(context.Background(), assignment{ID: "op1", Type: "agent.ping", TimeoutSeconds: 10})
	if final.Status != "succeeded" || final.Progress == nil || *final.Progress != 100 {
		t.Fatalf("unexpected final report %+v", final)
	}
	if len(final.Result) == 0 {
		t.Fatal("missing result")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 || f.reports[0].Status != "running" {
		t.Fatalf("expected a running progress report, got %+v", f.reports)
	}
}

func TestExecuteRejectsUnknownType(t *testing.T) {
	r := newRunner(Config{})
	final := r.execute(context.Background(), assignment{ID: "op", Type: "shell.exec", TimeoutSeconds: 10})
	if final.Status != "failed" || !strings.Contains(final.Error, "not supported") {
		t.Fatalf("unexpected %+v", final)
	}
}

func TestExecuteTimesOut(t *testing.T) {
	f := &fakeAPI{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	r := newRunner(Config{API: srv.URL, Token: "tok", ServerID: "srv"})
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	final := r.execute(ctx, assignment{ID: "op", Type: "agent.ping", TimeoutSeconds: 1})
	if final.Status != "timed_out" {
		t.Fatalf("want timed_out, got %+v", final)
	}
}

func TestSupportedOperationsAreAllowlisted(t *testing.T) {
	for _, op := range supportedOperations() {
		if _, ok := handlers[op]; !ok {
			t.Errorf("advertised operation %q has no handler", op)
		}
	}
}
