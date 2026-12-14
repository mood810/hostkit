package main

// Phase 4: processes, services, Docker, logs and networking administration.
//
// Security model (mirrors backend/internal/operations/admin.go):
//   - Every operation is re-validated here; the agent never trusts the API.
//   - Processes are read from procfs and signalled with kill(2). PID 1 and
//     the agent itself are refused.
//   - systemctl and journalctl are executed with fixed argument lists via
//     exec (never a shell); unit names are validated and passed after "--".
//   - Docker is reached only through the local Engine API socket, with a
//     fixed set of endpoints. Environment values are redacted on inspect.
//   - Log files are confined to /var/log after symlink resolution.
//   - Results are bounded so they fit the 128 KiB result limit.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	adminMaxLogLines    = 2000
	adminDefaultLines   = 200
	adminResultBudget   = 120 << 10
	adminMaxProcesses   = 600
	adminMaxCmdline     = 300
	adminMaxCmdOutput   = 4 << 20
	adminFileTailBytes  = 8 << 20
	adminMaxLogSources  = 300
	adminDockerTimeout  = 30 * time.Second
	adminCPUSampleDelay = 500 * time.Millisecond
)

func init() {
	for k, h := range map[string]handler{
		"process.list": runProcessList, "process.signal": runProcessSignal,
		"service.list": runServiceList, "service.status": runServiceStatus, "service.config": runServiceConfig,
		"service.logs": runServiceLogs, "service.action": runServiceAction,
		"docker.info": runDockerInfo, "docker.containers": runDockerContainers, "docker.inspect": runDockerInspect,
		"docker.stats": runDockerStats, "docker.logs": runDockerLogs, "docker.images": runDockerImages,
		"docker.volumes": runDockerVolumes, "docker.networks": runDockerNetworks, "docker.events": runDockerEvents,
		"docker.action": runDockerAction, "docker.image_pull": runDockerImagePull, "docker.image_remove": runDockerImageRemove,
		"log.sources": runLogSources, "log.query": runLogQuery,
		"net.info": runNetInfo, "net.check": runNetCheck,
	} {
		handlers[k] = h
	}
}

// ---------------------------------------------------------------------------
// Shared helpers

func noAdminParams(params json.RawMessage) error {
	if t := bytes.TrimSpace(params); len(t) > 0 && !bytes.Equal(t, []byte("null")) && !bytes.Equal(t, []byte("{}")) {
		return errors.New("this operation takes no parameters")
	}
	return nil
}

func decodeAdmin(params json.RawMessage, v any) error {
	if t := bytes.TrimSpace(params); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		params = json.RawMessage(`{}`)
	}
	return decodeParams(params, v)
}

func procRoot(cfg Config) string {
	if cfg.ProcRoot != "" {
		return cfg.ProcRoot
	}
	return "/proc"
}

func lineCount(n int) (int, error) {
	if n == 0 {
		return adminDefaultLines, nil
	}
	if n < 1 || n > adminMaxLogLines {
		return 0, fmt.Errorf("lines must be between 1 and %d", adminMaxLogLines)
	}
	return n, nil
}

// fitLines drops the oldest lines until the JSON encoding fits the budget.
func fitLines(lines []string, budget int) ([]string, bool) {
	size := 0
	for i := len(lines) - 1; i >= 0; i-- {
		size += len(lines[i]) + 8
		if size > budget {
			return lines[i+1:], true
		}
	}
	return lines, false
}

func splitLines(b []byte) []string {
	s := strings.TrimRight(strings.ToValidUTF8(string(b), "\uFFFD"), "\n")
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "\n")
}

// runFixed executes a binary with a fixed argument list (no shell).
func runFixed(ctx context.Context, name string, args ...string) ([]byte, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not available to the agent on this server", name)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, n: adminMaxCmdOutput}
	cmd.Stderr = &limitedBuffer{b: &stderr, n: 16 << 10}
	err = cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), ctx.Err()
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), &cmdError{msg: limit(msg, 2000), err: err}
	}
	return out.Bytes(), nil
}

type cmdError struct {
	msg string
	err error
}

func (e *cmdError) Error() string { return e.msg }
func (e *cmdError) Unwrap() error { return e.err }

type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// ---------------------------------------------------------------------------
// Validation (defence in depth; mirrors the API)

var (
	agentUnitPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,199}$`)
	agentUnitSuffixes     = []string{".service", ".socket", ".timer", ".target", ".mount", ".path"}
	agentContainerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	agentImagePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	agentHostPattern      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
)

func agentCleanUnit(u string) (string, error) {
	u = strings.TrimSpace(u)
	if !agentUnitPattern.MatchString(u) {
		return "", errors.New("invalid unit name")
	}
	for _, s := range agentUnitSuffixes {
		if strings.HasSuffix(u, s) {
			return u, nil
		}
	}
	if strings.Contains(u, ".") && !strings.Contains(u, "@") {
		return "", errors.New("unsupported unit type")
	}
	return u + ".service", nil
}

// ---------------------------------------------------------------------------
// Processes

type processInfo struct {
	PID        int     `json:"pid"`
	PPID       int     `json:"ppid"`
	Name       string  `json:"name"`
	State      string  `json:"state"`
	User       string  `json:"user"`
	UID        int     `json:"uid"`
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float64 `json:"mem_percent"`
	RSSBytes   uint64  `json:"rss_bytes"`
	Threads    int     `json:"threads"`
	StartedAt  string  `json:"started_at,omitempty"`
	RuntimeSec int64   `json:"runtime_seconds"`
	Command    string  `json:"command"`
	Self       bool    `json:"self,omitempty"`
}

type procSample struct {
	ppid, threads int
	name, state   string
	ticks         uint64
	startTicks    uint64
	rssPages      uint64
}

const clockTicks = 100 // USER_HZ on all mainstream Linux architectures

func readProcStat(root string, pid int) (procSample, error) {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return procSample{}, err
	}
	return parseProcStat(string(b))
}

// parseProcStat parses /proc/<pid>/stat; the command may contain spaces and
// parentheses, so it is delimited by the first "(" and last ")".
func parseProcStat(s string) (procSample, error) {
	open, closeIdx := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || closeIdx < open {
		return procSample{}, errors.New("malformed stat")
	}
	f := strings.Fields(s[closeIdx+1:])
	if len(f) < 22 {
		return procSample{}, errors.New("malformed stat")
	}
	num := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
	return procSample{
		name: s[open+1 : closeIdx], state: f[0], ppid: int(num(1)),
		ticks: num(11) + num(12), threads: int(num(17)), startTicks: num(19), rssPages: num(21),
	}, nil
}

var sensitiveArg = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|pwd)`)
var urlCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)

// redactCommand hides values of credential-looking arguments.
func redactCommand(args []string) string {
	out := make([]string, 0, len(args))
	redactNext := false
	for _, a := range args {
		if redactNext {
			out = append(out, "[REDACTED]")
			redactNext = false
			continue
		}
		a = urlCreds.ReplaceAllString(a, "${1}${2}:[REDACTED]@")
		if k, _, ok := strings.Cut(a, "="); ok && sensitiveArg.MatchString(k) {
			out = append(out, k+"=[REDACTED]")
			continue
		}
		if strings.HasPrefix(a, "-") && sensitiveArg.MatchString(a) {
			redactNext = true
		}
		out = append(out, a)
	}
	return limit(strings.Join(out, " "), adminMaxCmdline)
}

func loadUserNames(cfg Config) map[int]string {
	out := map[int]string{}
	f, err := os.Open(hostPath(cfg, "/etc/passwd"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 3 {
			if id, err := strconv.Atoi(p[2]); err == nil {
				if _, ok := out[id]; !ok {
					out[id] = p[0]
				}
			}
		}
	}
	return out
}

func listPIDs(root string) []int {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range ents {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

func readUptime(root string) float64 {
	b, err := os.ReadFile(filepath.Join(root, "uptime"))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func readMemTotal(root string) uint64 {
	f, err := os.Open(filepath.Join(root, "meminfo"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "MemTotal:"); ok {
			n, _ := strconv.ParseUint(strings.Fields(v)[0], 10, 64)
			return n * 1024
		}
	}
	return 0
}

func procUID(root string, pid int) int {
	b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "status"))
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				id, _ := strconv.Atoi(f[0])
				return id
			}
		}
	}
	return -1
}

func runProcessList(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	root := procRoot(cfg)
	pids := listPIDs(root)
	if len(pids) == 0 {
		return opResult{}, fmt.Errorf("cannot read processes from %s", root)
	}
	first := map[int]uint64{}
	for _, pid := range pids {
		if s, err := readProcStat(root, pid); err == nil {
			first[pid] = s.ticks
		}
	}
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return opResult{}, ctx.Err()
	case <-time.After(adminCPUSampleDelay):
	}
	elapsed := time.Since(t0).Seconds()
	progress(50, "sampling processes")
	uptime := readUptime(root)
	memTotal := readMemTotal(root)
	pageSize := uint64(os.Getpagesize())
	users := loadUserNames(cfg)
	bootTime := time.Now().Add(-time.Duration(uptime * float64(time.Second)))
	self := os.Getpid()
	procs := make([]processInfo, 0, len(pids))
	for _, pid := range listPIDs(root) {
		s, err := readProcStat(root, pid)
		if err != nil {
			continue
		}
		p := processInfo{PID: pid, PPID: s.ppid, Name: s.name, State: s.state, Threads: s.threads, RSSBytes: s.rssPages * pageSize, Self: pid == self}
		if prev, ok := first[pid]; ok && elapsed > 0 && s.ticks >= prev {
			p.CPUPercent = round1(float64(s.ticks-prev) / clockTicks / elapsed * 100)
		}
		if memTotal > 0 {
			p.MemPercent = round1(float64(p.RSSBytes) / float64(memTotal) * 100)
		}
		if uptime > 0 {
			startSec := float64(s.startTicks) / clockTicks
			p.RuntimeSec = int64(uptime - startSec)
			p.StartedAt = bootTime.Add(time.Duration(startSec * float64(time.Second))).UTC().Format(time.RFC3339)
		}
		p.UID = procUID(root, pid)
		if n, ok := users[p.UID]; ok {
			p.User = n
		} else if p.UID >= 0 {
			p.User = strconv.Itoa(p.UID)
		}
		if b, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pid), "cmdline")); err == nil && len(b) > 0 {
			p.Command = redactCommand(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"))
		} else {
			p.Command = "[" + s.name + "]"
		}
		procs = append(procs, p)
	}
	sort.Slice(procs, func(i, j int) bool {
		if procs[i].CPUPercent != procs[j].CPUPercent {
			return procs[i].CPUPercent > procs[j].CPUPercent
		}
		return procs[i].RSSBytes > procs[j].RSSBytes
	})
	total := len(procs)
	truncated := false
	if len(procs) > adminMaxProcesses {
		procs, truncated = procs[:adminMaxProcesses], true
	}
	return opResult{
		Output: fmt.Sprintf("%d processes", total),
		Result: map[string]any{"processes": procs, "total": total, "truncated": truncated, "memory_total_bytes": memTotal,
			"collected_at": time.Now().UTC().Format(time.RFC3339), "agent_pid": self},
	}, nil
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

var agentSignals = map[string]syscall.Signal{"TERM": syscall.SIGTERM, "KILL": syscall.SIGKILL, "HUP": syscall.SIGHUP, "INT": syscall.SIGINT}

func runProcessSignal(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		PID    int    `json:"pid"`
		Signal string `json:"signal"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	sigName := strings.TrimPrefix(strings.ToUpper(p.Signal), "SIG")
	if sigName == "" {
		sigName = "TERM"
	}
	sig, ok := agentSignals[sigName]
	if !ok {
		return opResult{}, errors.New("signal must be TERM, INT, HUP or KILL")
	}
	if p.PID <= 1 {
		return opResult{}, errors.New("refusing to signal PID 1")
	}
	if p.PID == os.Getpid() || p.PID == os.Getppid() {
		return opResult{}, errors.New("refusing to signal the agent itself")
	}
	s, err := readProcStat(procRoot(cfg), p.PID)
	if err != nil {
		return opResult{}, fmt.Errorf("process %d not found", p.PID)
	}
	proc, err := os.FindProcess(p.PID)
	if err != nil {
		return opResult{}, err
	}
	if err := proc.Signal(sig); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return opResult{}, fmt.Errorf("process %d has already exited", p.PID)
		}
		return opResult{}, fmt.Errorf("could not signal process %d: %v", p.PID, err)
	}
	// Report whether it exited shortly after.
	exited := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if _, err := readProcStat(procRoot(cfg), p.PID); err != nil {
			exited = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	msg := fmt.Sprintf("sent SIG%s to %d (%s)", sigName, p.PID, s.name)
	if exited {
		msg += "; process exited"
	}
	return opResult{Output: msg, Result: map[string]any{"pid": p.PID, "signal": sigName, "name": s.name, "exited": exited}}, nil
}

// ---------------------------------------------------------------------------
// Services (systemd)

type serviceInfo struct {
	Unit        string `json:"unit"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
	Enabled     string `json:"enabled"`
}

// parseListUnits parses `systemctl list-units --plain --no-legend` output.
func parseListUnits(b []byte) []serviceInfo {
	var out []serviceInfo
	for _, l := range splitLines(b) {
		l = strings.TrimLeft(l, "● *")
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		desc := ""
		if len(f) > 4 {
			desc = strings.Join(f[4:], " ")
		}
		out = append(out, serviceInfo{Unit: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: desc})
	}
	return out
}

// parseUnitFiles parses `systemctl list-unit-files --no-legend` output.
func parseUnitFiles(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range splitLines(b) {
		if f := strings.Fields(l); len(f) >= 2 {
			out[f[0]] = f[1]
		}
	}
	return out
}

func runServiceList(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	units, err := runFixed(ctx, "systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return opResult{}, fmt.Errorf("listing services failed: %v", err)
	}
	files, _ := runFixed(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	states := parseUnitFiles(files)
	list := parseListUnits(units)
	seen := map[string]bool{}
	for i := range list {
		seen[list[i].Unit] = true
		list[i].Enabled = states[list[i].Unit]
	}
	// Installed but never loaded units (e.g. disabled services).
	for u, st := range states {
		if !seen[u] && !strings.Contains(u, "@.") {
			list = append(list, serviceInfo{Unit: u, Load: "not-loaded", Active: "inactive", Sub: "dead", Enabled: st})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Unit < list[j].Unit })
	return opResult{Output: fmt.Sprintf("%d services", len(list)), Result: map[string]any{"services": list}}, nil
}

var serviceProps = []string{"Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "MainPID",
	"ActiveEnterTimestamp", "ExecMainStartTimestamp", "MemoryCurrent", "CPUUsageNSec", "TasksCurrent", "FragmentPath",
	"Restart", "NRestarts", "Result", "User", "Type", "CanReload", "CanStart", "CanStop"}

func parseShow(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range splitLines(b) {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}

func runServiceStatus(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Unit string `json:"unit"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	unit, err := agentCleanUnit(p.Unit)
	if err != nil {
		return opResult{}, err
	}
	b, err := runFixed(ctx, "systemctl", "show", "--no-pager", "-p", strings.Join(serviceProps, ","), "--", unit)
	if err != nil {
		return opResult{}, err
	}
	props := parseShow(b)
	if props["LoadState"] == "not-found" {
		return opResult{}, fmt.Errorf("unit %s not found", unit)
	}
	res := map[string]any{"unit": unit, "properties": props}
	if ts := props["ActiveEnterTimestamp"]; ts != "" && props["ActiveState"] == "active" {
		if t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", ts); err == nil {
			res["uptime_seconds"] = int64(time.Since(t).Seconds())
		}
	}
	return opResult{Output: fmt.Sprintf("%s is %s (%s)", unit, props["ActiveState"], props["SubState"]), Result: res}, nil
}

func runServiceConfig(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Unit string `json:"unit"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	unit, err := agentCleanUnit(p.Unit)
	if err != nil {
		return opResult{}, err
	}
	b, err := runFixed(ctx, "systemctl", "cat", "--no-pager", "--", unit)
	if err != nil {
		return opResult{}, err
	}
	content := limit(strings.ToValidUTF8(string(b), "\uFFFD"), adminResultBudget)
	return opResult{Output: "unit configuration loaded", Result: map[string]any{"unit": unit, "content": content, "truncated": len(content) < len(b)}}, nil
}

func runServiceLogs(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Unit  string `json:"unit"`
		Lines int    `json:"lines"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	unit, err := agentCleanUnit(p.Unit)
	if err != nil {
		return opResult{}, err
	}
	n, err := lineCount(p.Lines)
	if err != nil {
		return opResult{}, err
	}
	b, err := runFixed(ctx, "journalctl", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(n), "-u", unit)
	if err != nil {
		return opResult{}, err
	}
	lines, truncated := fitLines(splitLines(b), adminResultBudget)
	return opResult{Output: fmt.Sprintf("%d lines", len(lines)), Result: map[string]any{"unit": unit, "lines": lines, "truncated": truncated}}, nil
}

var agentServiceActions = map[string]bool{"start": true, "stop": true, "restart": true, "reload": true, "enable": true, "disable": true}

func runServiceAction(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Unit   string `json:"unit"`
		Action string `json:"action"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	unit, err := agentCleanUnit(p.Unit)
	if err != nil {
		return opResult{}, err
	}
	if !agentServiceActions[p.Action] {
		return opResult{}, errors.New("action must be start, stop, restart, reload, enable or disable")
	}
	progress(20, p.Action+" "+unit)
	if _, err := runFixed(ctx, "systemctl", p.Action, "--no-pager", "--", unit); err != nil {
		return opResult{}, fmt.Errorf("systemctl %s %s failed: %v", p.Action, unit, err)
	}
	b, _ := runFixed(ctx, "systemctl", "show", "--no-pager", "-p", "ActiveState,SubState,UnitFileState", "--", unit)
	props := parseShow(b)
	return opResult{
		Output: fmt.Sprintf("%s %s: now %s (%s), %s at boot", p.Action, unit, props["ActiveState"], props["SubState"], props["UnitFileState"]),
		Result: map[string]any{"unit": unit, "action": p.Action, "active": props["ActiveState"], "sub": props["SubState"], "enabled": props["UnitFileState"]},
	}, nil
}

// ---------------------------------------------------------------------------
// Docker (Engine API over the local unix socket)

func dockerSocket(cfg Config) string {
	if v := os.Getenv("DOCKER_SOCKET"); v != "" {
		return v
	}
	return hostPath(cfg, "/var/run/docker.sock")
}

type dockerClient struct{ http *http.Client }

func newDocker(cfg Config) (*dockerClient, error) {
	sock := dockerSocket(cfg)
	if _, err := os.Stat(sock); err != nil {
		return nil, errors.New("Docker is not installed or its socket is not reachable by the agent")
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}
	return &dockerClient{http: &http.Client{Transport: tr}}, nil
}

func (d *dockerClient) do(ctx context.Context, method, path string, q url.Values) (*http.Response, error) {
	u := "http://docker/v1.41" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Docker daemon unreachable: %v", err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var m struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &m) == nil && m.Message != "" {
			return nil, errors.New(m.Message)
		}
		return nil, fmt.Errorf("Docker API returned %s", resp.Status)
	}
	return resp, nil
}

func (d *dockerClient) getJSON(ctx context.Context, path string, q url.Values, v any) error {
	ctx, cancel := context.WithTimeout(ctx, adminDockerTimeout)
	defer cancel()
	resp, err := d.do(ctx, http.MethodGet, path, q)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

func dockerID(id string) (string, error) {
	if !agentContainerPattern.MatchString(id) {
		return "", errors.New("invalid container ID")
	}
	return id, nil
}

func runDockerInfo(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{Output: err.Error(), Result: map[string]any{"available": false, "error": err.Error()}}, nil
	}
	var info, ver map[string]any
	if err := d.getJSON(ctx, "/info", nil, &info); err != nil {
		return opResult{Output: err.Error(), Result: map[string]any{"available": false, "error": err.Error()}}, nil
	}
	_ = d.getJSON(ctx, "/version", nil, &ver)
	var df struct {
		LayersSize int64
		Images     []struct{ Size, SharedSize int64 }
		Containers []struct{ SizeRw int64 }
		Volumes    []struct{ UsageData struct{ Size int64 } }
		BuildCache []struct{ Size int64 }
	}
	usage := map[string]int64{}
	if err := d.getJSON(ctx, "/system/df", nil, &df); err == nil {
		usage["images"] = df.LayersSize
		for _, c := range df.Containers {
			usage["containers"] += c.SizeRw
		}
		for _, v := range df.Volumes {
			if v.UsageData.Size > 0 {
				usage["volumes"] += v.UsageData.Size
			}
		}
		for _, b := range df.BuildCache {
			usage["build_cache"] += b.Size
		}
	}
	pick := func(m map[string]any, keys ...string) map[string]any {
		out := map[string]any{}
		for _, k := range keys {
			if v, ok := m[k]; ok {
				out[k] = v
			}
		}
		return out
	}
	return opResult{Output: "Docker daemon reachable", Result: map[string]any{
		"available": true,
		"info": pick(info, "Name", "ServerVersion", "Containers", "ContainersRunning", "ContainersPaused", "ContainersStopped",
			"Images", "Driver", "OperatingSystem", "KernelVersion", "NCPU", "MemTotal", "DockerRootDir", "CgroupDriver", "Swarm"),
		"version": pick(ver, "Version", "ApiVersion", "GoVersion", "Os", "Arch"),
		"disk_usage": usage,
	}}, nil
}

func runDockerContainers(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		All bool `json:"all"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	q := url.Values{}
	if p.All {
		q.Set("all", "1")
	}
	var raw []struct {
		ID      string `json:"Id"`
		Names   []string
		Image   string
		Command string
		Created int64
		State   string
		Status  string
		Ports   []struct {
			IP          string
			PrivatePort int
			PublicPort  int
			Type        string
		}
		Labels map[string]string
	}
	if err := d.getJSON(ctx, "/containers/json", q, &raw); err != nil {
		return opResult{}, err
	}
	out := make([]map[string]any, 0, len(raw))
	for _, c := range raw {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ports := []string{}
		for _, pt := range c.Ports {
			if pt.PublicPort > 0 {
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", pt.IP, pt.PublicPort, pt.PrivatePort, pt.Type))
			} else {
				ports = append(ports, fmt.Sprintf("%d/%s", pt.PrivatePort, pt.Type))
			}
		}
		out = append(out, map[string]any{"id": c.ID[:min(12, len(c.ID))], "full_id": c.ID, "name": name, "image": c.Image,
			"command": limit(c.Command, 200), "created": time.Unix(c.Created, 0).UTC().Format(time.RFC3339), "state": c.State,
			"status": c.Status, "ports": ports, "compose_project": c.Labels["com.docker.compose.project"]})
	}
	return opResult{Output: fmt.Sprintf("%d containers", len(out)), Result: map[string]any{"containers": out}}, nil
}

func runDockerInspect(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		ID string `json:"id"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	id, err := dockerID(p.ID)
	if err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	var m map[string]any
	if err := d.getJSON(ctx, "/containers/"+id+"/json", nil, &m); err != nil {
		return opResult{}, err
	}
	redactDockerInspect(m)
	b, _ := json.Marshal(m)
	if len(b) > adminResultBudget {
		delete(m, "GraphDriver")
		if hc, ok := m["HostConfig"].(map[string]any); ok {
			for k := range hc {
				switch k {
				case "Binds", "PortBindings", "RestartPolicy", "NetworkMode", "Memory", "NanoCpus", "Privileged":
				default:
					delete(hc, k)
				}
			}
		}
	}
	return opResult{Output: "container inspected", Result: map[string]any{"container": m}}, nil
}

// redactDockerInspect replaces every environment value with a placeholder.
func redactDockerInspect(m map[string]any) {
	if c, ok := m["Config"].(map[string]any); ok {
		if env, ok := c["Env"].([]any); ok {
			for i, e := range env {
				if s, ok := e.(string); ok {
					k, _, _ := strings.Cut(s, "=")
					env[i] = k + "=[REDACTED]"
				}
			}
		}
	}
}

func runDockerStats(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		ID string `json:"id"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	id, err := dockerID(p.ID)
	if err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	var s dockerStatsRaw
	if err := d.getJSON(ctx, "/containers/"+id+"/stats", url.Values{"stream": {"false"}}, &s); err != nil {
		return opResult{}, err
	}
	return opResult{Output: "stats collected", Result: s.summary()}, nil
}

type dockerStatsRaw struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs  int    `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks    map[string]struct{ RxBytes, TxBytes uint64 } `json:"networks"`
	BlkioStats struct {
		IOServiceBytesRecursive []struct {
			Op    string
			Value uint64
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
	PidsStats struct {
		Current uint64 `json:"current"`
	} `json:"pids_stats"`
}

func (s dockerStatsRaw) summary() map[string]any {
	cpu := 0.0
	cd := float64(s.CPUStats.CPUUsage.TotalUsage) - float64(s.PreCPUStats.CPUUsage.TotalUsage)
	sd := float64(s.CPUStats.SystemUsage) - float64(s.PreCPUStats.SystemUsage)
	if cd > 0 && sd > 0 {
		n := s.CPUStats.OnlineCPUs
		if n == 0 {
			n = 1
		}
		cpu = round1(cd / sd * float64(n) * 100)
	}
	mem := s.MemoryStats.Usage
	if c, ok := s.MemoryStats.Stats["inactive_file"]; ok && c < mem {
		mem -= c
	}
	var rx, tx, rd, wr uint64
	for _, n := range s.Networks {
		rx += n.RxBytes
		tx += n.TxBytes
	}
	for _, b := range s.BlkioStats.IOServiceBytesRecursive {
		switch strings.ToLower(b.Op) {
		case "read":
			rd += b.Value
		case "write":
			wr += b.Value
		}
	}
	memPct := 0.0
	if s.MemoryStats.Limit > 0 {
		memPct = round1(float64(mem) / float64(s.MemoryStats.Limit) * 100)
	}
	return map[string]any{"cpu_percent": cpu, "memory_bytes": mem, "memory_limit_bytes": s.MemoryStats.Limit, "memory_percent": memPct,
		"net_rx_bytes": rx, "net_tx_bytes": tx, "block_read_bytes": rd, "block_write_bytes": wr, "pids": s.PidsStats.Current}
}

// demuxDockerLogs splits Docker's multiplexed stdout/stderr stream. TTY
// containers send a raw stream, detected by an invalid frame header.
func demuxDockerLogs(b []byte) []byte {
	if len(b) < 8 || (b[0] != 0 && b[0] != 1 && b[0] != 2) || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return b
	}
	var out bytes.Buffer
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return out.Bytes()
}

func runDockerLogs(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		ID    string `json:"id"`
		Lines int    `json:"lines"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	id, err := dockerID(p.ID)
	if err != nil {
		return opResult{}, err
	}
	n, err := lineCount(p.Lines)
	if err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, adminDockerTimeout)
	defer cancel()
	resp, err := d.do(cctx, http.MethodGet, "/containers/"+id+"/logs", url.Values{"stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"}, "tail": {strconv.Itoa(n)}})
	if err != nil {
		return opResult{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, adminMaxCmdOutput))
	lines, truncated := fitLines(splitLines(demuxDockerLogs(raw)), adminResultBudget)
	return opResult{Output: fmt.Sprintf("%d lines", len(lines)), Result: map[string]any{"id": id, "lines": lines, "truncated": truncated}}, nil
}

func runDockerImages(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	var raw []struct {
		ID         string `json:"Id"`
		RepoTags   []string
		Created    int64
		Size       int64
		Containers int64
	}
	if err := d.getJSON(ctx, "/images/json", nil, &raw); err != nil {
		return opResult{}, err
	}
	out := make([]map[string]any, 0, len(raw))
	for _, im := range raw {
		id := strings.TrimPrefix(im.ID, "sha256:")
		out = append(out, map[string]any{"id": id[:min(12, len(id))], "full_id": im.ID, "tags": im.RepoTags, "size": im.Size,
			"created": time.Unix(im.Created, 0).UTC().Format(time.RFC3339), "containers": im.Containers})
	}
	return opResult{Output: fmt.Sprintf("%d images", len(out)), Result: map[string]any{"images": out}}, nil
}

func runDockerVolumes(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	var raw struct {
		Volumes []struct {
			Name, Driver, Mountpoint, CreatedAt, Scope string
			Labels                                     map[string]string
		}
	}
	if err := d.getJSON(ctx, "/volumes", nil, &raw); err != nil {
		return opResult{}, err
	}
	out := make([]map[string]any, 0, len(raw.Volumes))
	for _, v := range raw.Volumes {
		out = append(out, map[string]any{"name": v.Name, "driver": v.Driver, "mountpoint": v.Mountpoint, "created": v.CreatedAt, "scope": v.Scope})
	}
	return opResult{Output: fmt.Sprintf("%d volumes", len(out)), Result: map[string]any{"volumes": out}}, nil
}

func runDockerNetworks(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	var raw []struct {
		ID         string `json:"Id"`
		Name       string
		Driver     string
		Scope      string
		Internal   bool
		IPAM       struct{ Config []struct{ Subnet, Gateway string } }
		Containers map[string]any
	}
	if err := d.getJSON(ctx, "/networks", nil, &raw); err != nil {
		return opResult{}, err
	}
	out := make([]map[string]any, 0, len(raw))
	for _, n := range raw {
		subnets := []string{}
		for _, c := range n.IPAM.Config {
			if c.Subnet != "" {
				subnets = append(subnets, c.Subnet)
			}
		}
		out = append(out, map[string]any{"id": n.ID[:min(12, len(n.ID))], "name": n.Name, "driver": n.Driver, "scope": n.Scope,
			"internal": n.Internal, "subnets": subnets, "containers": len(n.Containers)})
	}
	return opResult{Output: fmt.Sprintf("%d networks", len(out)), Result: map[string]any{"networks": out}}, nil
}

func runDockerEvents(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		SinceMinutes int `json:"since_minutes"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if p.SinceMinutes == 0 {
		p.SinceMinutes = 60
	}
	if p.SinceMinutes < 1 || p.SinceMinutes > 1440 {
		return opResult{}, errors.New("since_minutes must be between 1 and 1440")
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	now := time.Now()
	q := url.Values{"since": {strconv.FormatInt(now.Add(-time.Duration(p.SinceMinutes)*time.Minute).Unix(), 10)}, "until": {strconv.FormatInt(now.Unix(), 10)}}
	cctx, cancel := context.WithTimeout(ctx, adminDockerTimeout)
	defer cancel()
	resp, err := d.do(cctx, http.MethodGet, "/events", q)
	if err != nil {
		return opResult{}, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(io.LimitReader(resp.Body, adminMaxCmdOutput))
	events := []map[string]any{}
	size := 0
	for {
		var e struct {
			Type, Action string
			Actor        struct {
				ID         string
				Attributes map[string]string
			}
			Time int64 `json:"time"`
		}
		if err := dec.Decode(&e); err != nil {
			break
		}
		name := e.Actor.Attributes["name"]
		ev := map[string]any{"time": time.Unix(e.Time, 0).UTC().Format(time.RFC3339), "type": e.Type, "action": limit(e.Action, 100),
			"id": e.Actor.ID[:min(12, len(e.Actor.ID))], "name": name, "image": e.Actor.Attributes["image"]}
		size += 200 + len(name)
		events = append(events, ev)
	}
	truncated := false
	for size > adminResultBudget && len(events) > 0 {
		events, truncated, size = events[1:], true, size-200
	}
	return opResult{Output: fmt.Sprintf("%d events", len(events)), Result: map[string]any{"events": events, "truncated": truncated, "since_minutes": p.SinceMinutes}}, nil
}

var agentContainerActions = map[string]bool{"start": true, "stop": true, "restart": true, "pause": true, "unpause": true}

func runDockerAction(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	id, err := dockerID(p.ID)
	if err != nil {
		return opResult{}, err
	}
	if !agentContainerActions[p.Action] {
		return opResult{}, errors.New("action must be start, stop, restart, pause or unpause")
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	progress(20, p.Action+" "+id)
	resp, err := d.do(ctx, http.MethodPost, "/containers/"+id+"/"+p.Action, nil)
	if err != nil {
		return opResult{}, fmt.Errorf("%s failed: %v", p.Action, err)
	}
	resp.Body.Close()
	var st struct {
		State struct{ Status string }
		Name  string
	}
	_ = d.getJSON(ctx, "/containers/"+id+"/json", nil, &st)
	return opResult{Output: fmt.Sprintf("%s %s: now %s", p.Action, strings.TrimPrefix(st.Name, "/"), st.State.Status),
		Result: map[string]any{"id": id, "action": p.Action, "state": st.State.Status}}, nil
}

func runDockerImagePull(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Image string `json:"image"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	img := strings.TrimSpace(p.Image)
	if !agentImagePattern.MatchString(img) || strings.Contains(img, "..") {
		return opResult{}, errors.New("invalid image reference")
	}
	repo, tag := img, "latest"
	if at := strings.Index(img, "@"); at >= 0 {
		repo, tag = img[:at], img[at+1:]
	} else if c := strings.LastIndex(img, ":"); c > strings.LastIndex(img, "/") {
		repo, tag = img[:c], img[c+1:]
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	progress(5, "pulling "+img)
	resp, err := d.do(ctx, http.MethodPost, "/images/create", url.Values{"fromImage": {repo}, "tag": {tag}})
	if err != nil {
		return opResult{}, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	last := ""
	for {
		var m struct {
			Status, Error string
		}
		if err := dec.Decode(&m); err != nil {
			break
		}
		if m.Error != "" {
			return opResult{}, errors.New(limit(m.Error, 1000))
		}
		if m.Status != "" {
			last = m.Status
		}
	}
	if ctx.Err() != nil {
		return opResult{}, ctx.Err()
	}
	return opResult{Output: limit(last, 500), Result: map[string]any{"image": repo + ":" + tag, "status": last}}, nil
}

func runDockerImageRemove(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		ID    string `json:"id"`
		Force bool   `json:"force"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if !agentImagePattern.MatchString(p.ID) || strings.Contains(p.ID, "..") {
		return opResult{}, errors.New("invalid image ID")
	}
	d, err := newDocker(cfg)
	if err != nil {
		return opResult{}, err
	}
	q := url.Values{}
	if p.Force {
		q.Set("force", "1")
	}
	resp, err := d.do(ctx, http.MethodDelete, "/images/"+url.PathEscape(p.ID), q)
	if err != nil {
		return opResult{}, err
	}
	defer resp.Body.Close()
	var items []map[string]string
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&items)
	return opResult{Output: fmt.Sprintf("removed %s (%d layers)", p.ID, len(items)), Result: map[string]any{"id": p.ID, "removed": len(items)}}, nil
}

// ---------------------------------------------------------------------------
// Logs

const logRoot = "/var/log"

func runLogSources(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	_, jerr := exec.LookPath("journalctl")
	files := []map[string]any{}
	base := hostPath(cfg, logRoot)
	_ = filepath.WalkDir(base, func(p string, de os.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		rel, _ := filepath.Rel(base, p)
		if de.IsDir() {
			if strings.Count(rel, string(filepath.Separator)) >= 2 || rel == "journal" {
				return filepath.SkipDir
			}
			return nil
		}
		if !de.Type().IsRegular() || len(files) >= adminMaxLogSources || isCompressedLog(p) {
			return nil
		}
		fi, err := de.Info()
		if err != nil {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		f.Close()
		files = append(files, map[string]any{"path": filepath.ToSlash(filepath.Join(logRoot, rel)), "size": fi.Size(), "mod_time": fi.ModTime().UTC().Format(time.RFC3339)})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i]["path"].(string) < files[j]["path"].(string) })
	return opResult{Output: fmt.Sprintf("%d log files", len(files)), Result: map[string]any{"journal": jerr == nil, "files": files}}, nil
}

func isCompressedLog(p string) bool {
	for _, s := range []string{".gz", ".xz", ".bz2", ".zst", ".journal", ".journal~"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

var agentLogPriorities = map[string]bool{"emerg": true, "alert": true, "crit": true, "err": true, "warning": true, "notice": true, "info": true, "debug": true}

func filterLines(lines []string, grep string) []string {
	if grep == "" {
		return lines
	}
	g := strings.ToLower(grep)
	out := lines[:0:0]
	for _, l := range lines {
		if strings.Contains(strings.ToLower(l), g) {
			out = append(out, l)
		}
	}
	return out
}

func tailN(lines []string, n int) []string {
	if len(lines) > n {
		return lines[len(lines)-n:]
	}
	return lines
}

// resolveLogFile confines a path to /var/log after resolving symlinks.
func resolveLogFile(cfg Config, logical string) (string, error) {
	clean := filepath.ToSlash(filepath.Clean(logical))
	if !strings.HasPrefix(clean, logRoot+"/") {
		return "", errors.New("log files must be under /var/log")
	}
	base, err := filepath.EvalSymlinks(hostPath(cfg, logRoot))
	if err != nil {
		return "", errors.New("/var/log is not readable")
	}
	real, err := filepath.EvalSymlinks(hostPath(cfg, clean))
	if err != nil {
		return "", errors.New("log file not found")
	}
	if real != base && !strings.HasPrefix(real, base+string(filepath.Separator)) {
		return "", errors.New("log file resolves outside /var/log")
	}
	return real, nil
}

func runLogQuery(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Source     string `json:"source"`
		Unit       string `json:"unit"`
		Path       string `json:"path"`
		Lines      int    `json:"lines"`
		Grep       string `json:"grep"`
		Priority   string `json:"priority"`
		SinceHours int    `json:"since_hours"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	n, err := lineCount(p.Lines)
	if err != nil {
		return opResult{}, err
	}
	if len(p.Grep) > 200 {
		return opResult{}, errors.New("filter is too long")
	}
	if p.SinceHours < 0 || p.SinceHours > 24*31 {
		return opResult{}, errors.New("since_hours out of range")
	}
	var lines []string
	switch p.Source {
	case "journal":
		fetch := n
		if p.Grep != "" {
			fetch = n * 10
		}
		args := []string{"--no-pager", "-o", "short-iso", "-n", strconv.Itoa(fetch)}
		if p.Unit != "" {
			u, err := agentCleanUnit(p.Unit)
			if err != nil {
				return opResult{}, err
			}
			args = append(args, "-u", u)
		}
		if p.Priority != "" {
			if !agentLogPriorities[p.Priority] {
				return opResult{}, errors.New("invalid priority")
			}
			args = append(args, "-p", p.Priority)
		}
		if p.SinceHours > 0 {
			args = append(args, "--since", time.Now().Add(-time.Duration(p.SinceHours)*time.Hour).Format("2006-01-02 15:04:05"))
		}
		b, err := runFixed(ctx, "journalctl", args...)
		if err != nil {
			return opResult{}, err
		}
		lines = splitLines(b)
		lines = filterLines(lines, p.Grep)
	case "file":
		if p.Unit != "" || p.Priority != "" {
			return opResult{}, errors.New("unit and priority apply to the journal source only")
		}
		real, err := resolveLogFile(cfg, p.Path)
		if err != nil {
			return opResult{}, err
		}
		f, err := os.Open(real)
		if err != nil {
			return opResult{}, friendlyFSError(err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return opResult{}, errors.New("not a regular file")
		}
		off := int64(0)
		if st.Size() > adminFileTailBytes {
			off = st.Size() - adminFileTailBytes
		}
		buf := make([]byte, st.Size()-off)
		k, _ := f.ReadAt(buf, off)
		buf = buf[:k]
		if off > 0 {
			if i := bytes.IndexByte(buf, '\n'); i >= 0 {
				buf = buf[i+1:]
			}
		}
		lines = filterLines(splitLines(buf), p.Grep)
	default:
		return opResult{}, errors.New(`source must be "journal" or "file"`)
	}
	lines = tailN(lines, n)
	for i, l := range lines {
		lines[i] = limit(l, 4000)
	}
	lines, truncated := fitLines(lines, adminResultBudget)
	return opResult{Output: fmt.Sprintf("%d lines", len(lines)), Result: map[string]any{"source": p.Source, "lines": lines, "truncated": truncated}}, nil
}

// ---------------------------------------------------------------------------
// Networking

type listenSocket struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	inode   string
}

func parseHexAddr(s string, v6 bool) (string, int) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0
	}
	pn, _ := strconv.ParseUint(port, 16, 16)
	b := make([]byte, len(host)/2)
	for i := range b {
		v, _ := strconv.ParseUint(host[2*i:2*i+2], 16, 8)
		b[i] = byte(v)
	}
	// procfs stores addresses as host-endian 32-bit words.
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	ip := net.IP(b)
	if !v6 && len(b) == 4 {
		ip = net.IPv4(b[0], b[1], b[2], b[3])
	}
	return ip.String(), int(pn)
}

// parseProcNet returns listening sockets from /proc/net/{tcp,udp}[6].
func parseProcNet(r io.Reader, proto string, v6 bool) []listenSocket {
	var out []listenSocket
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		listening := (strings.HasPrefix(proto, "tcp") && f[3] == "0A") || (strings.HasPrefix(proto, "udp") && f[3] == "07")
		if !listening {
			continue
		}
		addr, port := parseHexAddr(f[1], v6)
		if strings.HasPrefix(proto, "udp") {
			if _, rport := parseHexAddr(f[2], v6); rport != 0 {
				continue
			}
		}
		out = append(out, listenSocket{Proto: proto, Address: addr, Port: port, inode: f[9]})
	}
	return out
}

// socketOwners maps socket inodes to PIDs by scanning /proc/<pid>/fd.
func socketOwners(root string) map[string]int {
	out := map[string]int{}
	for _, pid := range listPIDs(root) {
		dir := filepath.Join(root, strconv.Itoa(pid), "fd")
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if l, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil && strings.HasPrefix(l, "socket:[") {
				out[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = pid
			}
		}
	}
	return out
}

type routeEntry struct {
	Iface       string `json:"iface"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Mask        string `json:"mask"`
	Metric      int    `json:"metric"`
	Default     bool   `json:"default"`
}

func parseRoutes(r io.Reader) []routeEntry {
	var out []routeEntry
	sc := bufio.NewScanner(r)
	sc.Scan()
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		ip := func(h string) string {
			v, _ := strconv.ParseUint(h, 16, 32)
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, uint32(v))
			return net.IP(b).String()
		}
		metric, _ := strconv.Atoi(f[6])
		out = append(out, routeEntry{Iface: f[0], Destination: ip(f[1]), Gateway: ip(f[2]), Mask: ip(f[7]), Metric: metric, Default: f[1] == "00000000"})
	}
	return out
}

func parseResolv(r io.Reader) (servers, search []string) {
	servers, search = []string{}, []string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			servers = append(servers, f[1])
		case "search", "domain":
			search = append(search, f[1:]...)
		}
	}
	return
}

func runNetInfo(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	if err := noAdminParams(params); err != nil {
		return opResult{}, err
	}
	root := procRoot(cfg)
	ifaces := []map[string]any{}
	if list, err := net.Interfaces(); err == nil {
		for _, it := range list {
			addrs := []string{}
			if as, err := it.Addrs(); err == nil {
				for _, a := range as {
					addrs = append(addrs, a.String())
				}
			}
			ifaces = append(ifaces, map[string]any{"name": it.Name, "mac": it.HardwareAddr.String(), "mtu": it.MTU,
				"up": it.Flags&net.FlagUp != 0, "loopback": it.Flags&net.FlagLoopback != 0, "addresses": addrs})
		}
	}
	routes := []routeEntry{}
	if f, err := os.Open(filepath.Join(root, "net", "route")); err == nil {
		routes = parseRoutes(f)
		f.Close()
	}
	servers, search := []string{}, []string{}
	if f, err := os.Open(hostPath(cfg, "/etc/resolv.conf")); err == nil {
		servers, search = parseResolv(f)
		f.Close()
	}
	var socks []listenSocket
	for _, s := range []struct {
		file, proto string
		v6          bool
	}{{"tcp", "tcp", false}, {"tcp6", "tcp6", true}, {"udp", "udp", false}, {"udp6", "udp6", true}} {
		if f, err := os.Open(filepath.Join(root, "net", s.file)); err == nil {
			socks = append(socks, parseProcNet(f, s.proto, s.v6)...)
			f.Close()
		}
	}
	if ctx.Err() != nil {
		return opResult{}, ctx.Err()
	}
	owners := socketOwners(root)
	for i := range socks {
		if pid, ok := owners[socks[i].inode]; ok {
			socks[i].PID = pid
			if s, err := readProcStat(root, pid); err == nil {
				socks[i].Process = s.name
			}
		}
	}
	sort.Slice(socks, func(i, j int) bool {
		if socks[i].Port != socks[j].Port {
			return socks[i].Port < socks[j].Port
		}
		return socks[i].Proto < socks[j].Proto
	})
	if len(socks) > 1000 {
		socks = socks[:1000]
	}
	hostname, _ := os.Hostname()
	if b, err := os.ReadFile(hostPath(cfg, "/etc/hostname")); err == nil && cfg.HostRoot != "" {
		hostname = strings.TrimSpace(string(b))
	}
	return opResult{Output: fmt.Sprintf("%d interfaces, %d listening sockets", len(ifaces), len(socks)), Result: map[string]any{
		"hostname": hostname, "interfaces": ifaces, "routes": routes, "dns": map[string]any{"servers": servers, "search": search},
		"listening": socks, "container_namespace": cfg.HostRoot != "",
	}}, nil
}

func runNetCheck(ctx context.Context, cfg Config, params json.RawMessage, _ progressFn) (opResult, error) {
	var p struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	host := strings.TrimSpace(p.Host)
	if net.ParseIP(host) == nil && !agentHostPattern.MatchString(host) {
		return opResult{}, errors.New("host must be a host name or IP address")
	}
	if p.Port < 0 || p.Port > 65535 {
		return opResult{}, errors.New("port must be between 1 and 65535")
	}
	res := map[string]any{"host": host}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(rctx, host)
	cancel()
	res["dns_ms"] = time.Since(t0).Milliseconds()
	if err != nil {
		res["resolved"] = false
		res["dns_error"] = err.Error()
		return opResult{Output: "DNS lookup failed: " + err.Error(), Result: res}, nil
	}
	res["resolved"], res["addresses"] = true, addrs
	out := fmt.Sprintf("%s resolves to %s", host, strings.Join(addrs, ", "))
	if p.Port > 0 {
		res["port"] = p.Port
		var d net.Dialer
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		t1 := time.Now()
		c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(addrs[0], strconv.Itoa(p.Port)))
		cancel()
		res["connect_ms"] = time.Since(t1).Milliseconds()
		if err != nil {
			res["reachable"], res["connect_error"] = false, err.Error()
			out += fmt.Sprintf("; TCP %d unreachable: %v", p.Port, err)
		} else {
			c.Close()
			res["reachable"] = true
			out += fmt.Sprintf("; TCP %d reachable in %d ms", p.Port, res["connect_ms"])
		}
	}
	return opResult{Output: out, Result: res}, nil
}
