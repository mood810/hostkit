package main

// Operations channel: the agent polls the API for allowlisted operations,
// executes them locally and reports progress and results. The agent never
// executes arbitrary commands: every operation type maps to a fixed Go
// handler below, and parameters are validated again here.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/edgicode/edge-dhibix/agent/internal/buffer"
)

// ProtocolVersion of the operations channel spoken by this agent.
const ProtocolVersion = 1

// Limits mirrored from the API.
const (
	maxMessage = 2 << 10
	maxError   = 4 << 10
	maxOutput  = 64 << 10
	maxResult  = 128 << 10
)

var startedAt = time.Now()

type hostFacts struct {
	OSID              string   `json:"os_id,omitempty"`
	OSVersionID       string   `json:"os_version_id,omitempty"`
	OSPrettyName      string   `json:"os_pretty_name,omitempty"`
	OSFamily          string   `json:"os_family,omitempty"`
	Kernel            string   `json:"kernel,omitempty"`
	Arch              string   `json:"arch,omitempty"`
	InitSystem        string   `json:"init_system,omitempty"`
	PackageManagers   []string `json:"package_managers"`
	Firewalls         []string `json:"firewalls"`
	ContainerRuntimes []string `json:"container_runtimes"`
	Tools             []string `json:"tools"`
	InContainer       bool     `json:"in_container"`
}

type capabilities struct {
	ProtocolVersion  int       `json:"protocol_version"`
	AgentVersion     string    `json:"agent_version"`
	AgentVersionCode int       `json:"agent_version_code"`
	Operations       []string  `json:"operations"`
	RunningAsRoot    bool      `json:"running_as_root"`
	PrivilegedHelper bool      `json:"privileged_helper"`
	MaxConcurrent    int       `json:"max_concurrent"`
	Host             hostFacts `json:"host"`
	DetectedAt       time.Time `json:"detected_at"`
}

type assignment struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	Params         json.RawMessage `json:"params"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	DeadlineAt     time.Time       `json:"deadline_at"`
	Attempt        int             `json:"attempt"`
}

type pollRequest struct {
	ProtocolVersion int          `json:"protocol_version"`
	Capabilities    capabilities `json:"capabilities"`
	Held            []string     `json:"held"`
	WaitSeconds     int          `json:"wait_seconds"`
	MaxOperations   int          `json:"max_operations"`
}

type pollResponse struct {
	ProtocolVersion  int          `json:"protocol_version"`
	Operations       []assignment `json:"operations"`
	Cancel           []string     `json:"cancel"`
	PollAfterSeconds int          `json:"poll_after_seconds"`
}

type opReport struct {
	Status   string          `json:"status"`
	Progress *int            `json:"progress,omitempty"`
	Message  string          `json:"message,omitempty"`
	Output   string          `json:"output,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
}

type reportResponse struct {
	Status          string `json:"status"`
	CancelRequested bool   `json:"cancel_requested"`
}

// opResult is what a handler returns.
type opResult struct {
	Output string
	Result any
}

// progressFn lets handlers report intermediate progress.
type progressFn func(pct int, msg string)

type handler func(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error)

// handlers is the agent-side allowlist.
var handlers = map[string]handler{
	"agent.ping":       runPing,
	"system.inventory": runInventory,
}

func supportedOperations() []string {
	out := make([]string, 0, len(handlers))
	for k := range handlers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Runner

const maxConcurrent = 4

type runner struct {
	cfg    Config
	client *http.Client
	spill  *buffer.SpillBuffer
	wg     sync.WaitGroup

	mu sync.Mutex
	// held maps operation IDs to their cancel func while executing or
	// while the final report is still being delivered.
	held map[string]context.CancelFunc

	capsMu sync.Mutex
	caps   capabilities
	capsAt time.Time
}

func newRunner(cfg Config) *runner {
	return &runner{cfg: cfg, client: &http.Client{Timeout: 40 * time.Second}, held: map[string]context.CancelFunc{}}
}

func newRunnerWithSpill(cfg Config, spill *buffer.SpillBuffer) *runner {
	r := newRunner(cfg)
	r.spill = spill
	return r
}

// Wait waits up to timeout for running operation goroutines to finish or spill.
func (r *runner) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (r *runner) capabilities() capabilities {
	r.capsMu.Lock()
	defer r.capsMu.Unlock()
	if r.capsAt.IsZero() || time.Since(r.capsAt) > 10*time.Minute {
		r.caps = capabilities{
			ProtocolVersion: ProtocolVersion, AgentVersion: Version, AgentVersionCode: VersionCode, Operations: supportedOperations(),
			RunningAsRoot: os.Geteuid() == 0, PrivilegedHelper: privilegedAvailable(), MaxConcurrent: maxConcurrent,
			Host: detectHost(r.cfg), DetectedAt: time.Now().UTC(),
		}
		r.capsAt = time.Now()
	}
	return r.caps
}

func (r *runner) refreshCapabilities() {
	r.capsMu.Lock()
	r.capsAt = time.Time{}
	r.capsMu.Unlock()
}

func (r *runner) heldIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.held))
	for id := range r.held {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Run polls until ctx is cancelled.
func (r *runner) Run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		resp, err := r.poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var pe *permanentError
			if errors.As(err, &pe) && (pe.status == http.StatusNotFound || pe.status == http.StatusUpgradeRequired) {
				log.Printf("operations channel unavailable (%v); retrying in 5m", err)
				sleep(ctx, 5*time.Minute)
				continue
			}
			log.Printf("operations poll failed: %v", err)
			sleep(ctx, backoff)
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		for _, id := range resp.Cancel {
			r.mu.Lock()
			if cancel, ok := r.held[id]; ok && cancel != nil {
				log.Printf("operation %s: cancellation requested", id)
				cancel()
			}
			r.mu.Unlock()
		}
		for _, a := range resp.Operations {
			r.start(ctx, a)
		}
		if resp.PollAfterSeconds > 0 {
			sleep(ctx, time.Duration(resp.PollAfterSeconds)*time.Second)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (r *runner) poll(ctx context.Context) (pollResponse, error) {
	var out pollResponse
	req := pollRequest{ProtocolVersion: ProtocolVersion, Capabilities: r.capabilities(), Held: r.heldIDs(), WaitSeconds: 20, MaxOperations: maxConcurrent}
	err := r.post(ctx, "/api/v1/agents/operations/poll", req, &out)
	return out, err
}

func (r *runner) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.API+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Token", r.cfg.Token)
	req.Header.Set("X-Server-ID", r.cfg.ServerID)
	req.Header.Set("User-Agent", "edgicode-agent/"+Version)
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if !retryable(resp.StatusCode) {
			return fmt.Errorf("%w: %s", &permanentError{status: resp.StatusCode}, strings.TrimSpace(string(msg)))
		}
		return fmt.Errorf("API returned %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	return nil
}

// validAssignment re-validates an operation on the agent side.
func validAssignment(a assignment) error {
	if _, ok := handlers[a.Type]; !ok {
		return fmt.Errorf("operation type %q is not supported by this agent", a.Type)
	}
	if a.TimeoutSeconds < 1 || a.TimeoutSeconds > 3600 {
		return fmt.Errorf("invalid timeout %d", a.TimeoutSeconds)
	}
	if len(a.Params) > 16<<10 {
		return errors.New("parameters too large")
	}
	return nil
}

func (r *runner) start(parent context.Context, a assignment) {
	r.mu.Lock()
	if _, dup := r.held[a.ID]; dup {
		r.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(max(a.TimeoutSeconds, 1))*time.Second)
	r.held[a.ID] = cancel
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() {
			cancel()
			r.mu.Lock()
			delete(r.held, a.ID)
			r.mu.Unlock()
		}()
		final := r.execute(ctx, a)
		// Deliver the final report with retries; keep holding the ID meanwhile
		// so the API does not mark it lost.
		r.deliver(parent, a.ID, final)
		if a.Type == "system.inventory" && final.Status == "succeeded" {
			r.refreshCapabilities()
		}
	}()
}

func (r *runner) execute(ctx context.Context, a assignment) (final opReport) {
	if err := validAssignment(a); err != nil {
		return opReport{Status: "failed", Error: err.Error()}
	}
	log.Printf("operation %s (%s): starting", a.ID, a.Type)
	r.report(ctx, a.ID, opReport{Status: "running", Progress: intp(0), Message: "started"})
	progress := func(pct int, msg string) {
		r.report(ctx, a.ID, opReport{Status: "running", Progress: intp(clamp(pct)), Message: limit(msg, maxMessage)})
	}
	defer func() {
		if p := recover(); p != nil {
			final = opReport{Status: "failed", Error: fmt.Sprintf("agent handler panicked: %v", p)}
		}
	}()
	res, err := handlers[a.Type](ctx, r.cfg, a.Params, progress)
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return opReport{Status: "timed_out", Error: fmt.Sprintf("operation exceeded its %ds timeout", a.TimeoutSeconds)}
	case errors.Is(ctx.Err(), context.Canceled):
		return opReport{Status: "cancelled", Message: "stopped after cancellation request"}
	case err != nil:
		return opReport{Status: "failed", Error: limit(err.Error(), maxError), Output: limit(res.Output, maxOutput)}
	}
	rep := opReport{Status: "succeeded", Progress: intp(100), Message: "completed", Output: limit(res.Output, maxOutput)}
	if res.Result != nil {
		b, err := json.Marshal(res.Result)
		if err != nil || len(b) > maxResult {
			return opReport{Status: "failed", Error: "result too large or not serialisable"}
		}
		rep.Result = b
	}
	log.Printf("operation %s (%s): succeeded", a.ID, a.Type)
	return rep
}

func (r *runner) enqueueReport(id string, rep opReport) {
	if r.spill == nil {
		return
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return
	}
	if err := r.spill.Push(buffer.Record{
		Kind:      buffer.KindOpReport,
		TargetID:  id,
		Payload:   b,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		log.Printf("operation %s: spill report failed: %v", id, err)
	}
}

// DeliverQueuedReport replays a persisted operation progress/final report.
func (r *runner) DeliverQueuedReport(ctx context.Context, targetID string, payload json.RawMessage) error {
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return r.post(c, "/api/v1/agents/operations/"+targetID+"/report", json.RawMessage(payload), nil)
}

// report sends a progress update, spilling to disk on transient delivery failure.
func (r *runner) report(ctx context.Context, id string, rep opReport) {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out reportResponse
	if err := r.post(c, "/api/v1/agents/operations/"+id+"/report", rep, &out); err != nil {
		log.Printf("operation %s: progress report failed: %v", id, err)
		if !isPermanent(err) {
			r.enqueueReport(id, rep)
		}
		return
	}
	if out.CancelRequested {
		r.mu.Lock()
		if cancel, ok := r.held[id]; ok {
			cancel()
		}
		r.mu.Unlock()
	}
}

// deliver retries the final report until accepted, rejected permanently,
// or spills to disk on shutdown/outage so completion state is never lost.
func (r *runner) deliver(ctx context.Context, id string, rep opReport) {
	backoff := time.Second
	for attempt := 0; attempt < 12; attempt++ {
		c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := r.post(c, "/api/v1/agents/operations/"+id+"/report", rep, nil)
		cancel()
		if err == nil {
			return
		}
		var pe *permanentError
		if errors.As(err, &pe) {
			log.Printf("operation %s: final report rejected: %v", id, err)
			return
		}
		log.Printf("operation %s: final report failed (retrying): %v", id, err)
		if ctx.Err() != nil {
			r.enqueueReport(id, rep)
			return
		}
		sleep(ctx, backoff)
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
	r.enqueueReport(id, rep)
}

func intp(n int) *int { return &n }

func clamp(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

func limit(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ---------------------------------------------------------------------------
// Handlers

type pingParams struct {
	Message string `json:"message,omitempty"`
}

func runPing(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p pingParams
	if t := bytes.TrimSpace(params); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return opResult{}, fmt.Errorf("invalid parameters: %v", err)
		}
	}
	if utf8.RuneCountInString(p.Message) > 64 {
		return opResult{}, errors.New("message must be at most 64 characters")
	}
	host, _ := os.Hostname()
	now := time.Now().UTC()
	res := map[string]any{
		"agent_version":        Version,
		"agent_version_code":   VersionCode,
		"protocol_version":     ProtocolVersion,
		"agent_time":           now,
		"agent_uptime_seconds": int64(time.Since(startedAt) / time.Second),
		"hostname":             host,
		"go_version":           runtime.Version(),
		"echo":                 p.Message,
	}
	out := fmt.Sprintf("pong from %s (agent %s)", host, Version)
	if p.Message != "" {
		out += ": " + p.Message
	}
	return opResult{Output: out, Result: res}, nil
}

func runInventory(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	if t := bytes.TrimSpace(params); len(t) > 0 && !bytes.Equal(t, []byte("null")) && !bytes.Equal(t, []byte("{}")) {
		return opResult{}, errors.New("this operation takes no parameters")
	}
	progress(10, "detecting host facts")
	h := detectHost(cfg)
	if ctx.Err() != nil {
		return opResult{}, ctx.Err()
	}
	progress(90, "inventory collected")
	var b strings.Builder
	fmt.Fprintf(&b, "OS: %s\n", firstNonEmpty(h.OSPrettyName, h.OSID, runtime.GOOS))
	fmt.Fprintf(&b, "Kernel: %s (%s)\n", h.Kernel, h.Arch)
	fmt.Fprintf(&b, "Init system: %s\n", firstNonEmpty(h.InitSystem, "unknown"))
	fmt.Fprintf(&b, "Package managers: %s\n", joinOrNone(h.PackageManagers))
	fmt.Fprintf(&b, "Firewalls: %s\n", joinOrNone(h.Firewalls))
	fmt.Fprintf(&b, "Container runtimes: %s\n", joinOrNone(h.ContainerRuntimes))
	fmt.Fprintf(&b, "Tools: %s\n", joinOrNone(h.Tools))
	if h.InContainer {
		b.WriteString("Agent is running inside a container\n")
	}
	return opResult{Output: b.String(), Result: h}, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func joinOrNone(l []string) string {
	if len(l) == 0 {
		return "none detected"
	}
	return strings.Join(l, ", ")
}

// ---------------------------------------------------------------------------
// Host detection (read-only; never executes binaries)

func hostPath(cfg Config, p string) string {
	if cfg.HostRoot != "" {
		return filepath.Join(cfg.HostRoot, p)
	}
	return p
}

func parseOSRelease(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[k] = strings.Trim(v, `"'`)
	}
	return out
}

func osFamily(id, like string) string {
	all := " " + id + " " + like + " "
	for _, f := range []struct{ key, fam string }{
		{" debian ", "debian"}, {" ubuntu ", "debian"}, {" rhel ", "rhel"}, {" fedora ", "rhel"}, {" centos ", "rhel"},
		{" alpine ", "alpine"}, {" arch ", "arch"}, {" suse ", "suse"}, {" opensuse ", "suse"},
	} {
		if strings.Contains(all, f.key) {
			return f.fam
		}
	}
	return id
}

var binDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func hasBinary(cfg Config, name string) bool {
	for _, d := range binDirs {
		if st, err := os.Stat(hostPath(cfg, filepath.Join(d, name))); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

func detectAny(cfg Config, names map[string][]string) []string {
	out := []string{}
	for label, bins := range names {
		for _, b := range bins {
			if hasBinary(cfg, b) {
				out = append(out, label)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func detectHost(cfg Config) hostFacts {
	h := hostFacts{Arch: runtime.GOARCH}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if f, err := os.Open(hostPath(cfg, p)); err == nil {
			kv := parseOSRelease(io.LimitReader(f, 64<<10))
			f.Close()
			h.OSID, h.OSVersionID, h.OSPrettyName = kv["ID"], kv["VERSION_ID"], kv["PRETTY_NAME"]
			h.OSFamily = osFamily(kv["ID"], kv["ID_LIKE"])
			break
		}
	}
	procRoot := cfg.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	if b, err := os.ReadFile(filepath.Join(procRoot, "sys/kernel/osrelease")); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	switch {
	case exists(hostPath(cfg, "/run/systemd/system")):
		h.InitSystem = "systemd"
	case exists(hostPath(cfg, "/sbin/openrc")) || exists(hostPath(cfg, "/run/openrc")):
		h.InitSystem = "openrc"
	case exists(hostPath(cfg, "/etc/init.d")):
		h.InitSystem = "sysvinit"
	}
	h.PackageManagers = detectAny(cfg, map[string][]string{
		"apt": {"apt-get"}, "dnf": {"dnf"}, "yum": {"yum"}, "apk": {"apk"}, "pacman": {"pacman"}, "zypper": {"zypper"}, "snap": {"snap"}, "flatpak": {"flatpak"},
	})
	h.Firewalls = detectAny(cfg, map[string][]string{
		"ufw": {"ufw"}, "firewalld": {"firewall-cmd"}, "nftables": {"nft"}, "iptables": {"iptables"},
	})
	h.ContainerRuntimes = detectAny(cfg, map[string][]string{
		"docker": {"docker", "dockerd"}, "podman": {"podman"}, "containerd": {"containerd", "ctr"},
	})
	h.Tools = detectAny(cfg, map[string][]string{
		"systemctl": {"systemctl"}, "journalctl": {"journalctl"}, "ss": {"ss"}, "ip": {"ip"}, "rsync": {"rsync"},
		"tar": {"tar"}, "sudo": {"sudo"}, "openssl": {"openssl"}, "crontab": {"crontab"}, "logrotate": {"logrotate"},
	})
	h.InContainer = exists("/.dockerenv") || exists("/run/.containerenv")
	return h
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
