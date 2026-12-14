package main

// Phase 5: firewall management. UFW is fully managed; nftables and iptables
// are inspected (status and rules) and mutated only through UFW when present.
//
// Lockout safety: before any change the agent snapshots the ruleset. After
// the change it re-checks that the API is still reachable; if it is not
// within rollback_seconds the snapshot is restored automatically. Rules that
// would block the SSH port are refused unless override is set.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() {
	handlers["firewall.status"] = runFirewallStatus
	handlers["firewall.rules"] = runFirewallRules
	handlers["firewall.add_rule"] = runFirewallAdd
	handlers["firewall.delete_rule"] = runFirewallDelete
	handlers["firewall.toggle"] = runFirewallToggle
}

type fwRule struct {
	ID        string `json:"id"`
	Engine    string `json:"engine"`
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Proto     string `json:"proto"`
	Port      string `json:"port"`
	Source    string `json:"source"`
	Comment   string `json:"comment"`
	Raw       string `json:"raw"`
	SSH       bool   `json:"affects_ssh"`
}

func fwEngine() string {
	for _, e := range []string{"ufw", "nft", "iptables"} {
		if _, err := exec.LookPath(e); err == nil {
			if e == "nft" {
				return "nftables"
			}
			return e
		}
	}
	return ""
}

func sshPorts() []int {
	ports := map[int]bool{}
	if b, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && strings.EqualFold(f[0], "Port") {
				if n, err := strconv.Atoi(f[1]); err == nil {
					ports[n] = true
				}
			}
		}
	}
	if len(ports) == 0 {
		ports[22] = true
	}
	out := []int{}
	for p := range ports {
		out = append(out, p)
	}
	return out
}

func portCovers(spec string, port int) bool {
	if spec == "" {
		return true
	}
	spec = strings.SplitN(spec, "/", 2)[0]
	for _, part := range strings.Split(spec, ",") {
		if a, b, ok := strings.Cut(part, ":"); ok {
			x, _ := strconv.Atoi(a)
			y, _ := strconv.Atoi(b)
			if port >= x && port <= y {
				return true
			}
		} else if n, err := strconv.Atoi(part); err == nil && n == port {
			return true
		}
	}
	return false
}

func touchesSSH(port string) bool {
	for _, p := range sshPorts() {
		if portCovers(port, p) {
			return true
		}
	}
	return false
}

var ufwRuleLine = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)?\s*(.*)$`)

func ufwRules(ctx context.Context) ([]fwRule, bool, error) {
	b, err := runPriv(ctx, "ufw", "status", "numbered")
	if err != nil {
		return nil, false, err
	}
	s := string(b)
	enabled := strings.Contains(s, "Status: active")
	out := []fwRule{}
	for _, l := range strings.Split(s, "\n") {
		m := ufwRuleLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		to := strings.TrimSpace(m[2])
		r := fwRule{ID: "ufw:" + m[1], Engine: "ufw", Action: strings.ToLower(m[3]), Direction: strings.ToLower(m[4]), Raw: strings.TrimSpace(l)}
		if r.Direction == "" {
			r.Direction = "in"
		}
		from := strings.TrimSpace(m[5])
		if i := strings.Index(from, "#"); i >= 0 {
			r.Comment = strings.TrimSpace(from[i+1:])
			from = strings.TrimSpace(from[:i])
		}
		r.Source = from
		port := strings.Fields(to)
		if len(port) > 0 {
			r.Port = port[0]
			if pp := strings.SplitN(port[0], "/", 2); len(pp) == 2 {
				r.Port, r.Proto = pp[0], pp[1]
			}
		}
		if r.Proto == "" {
			r.Proto = "any"
		}
		if _, err := strconv.Atoi(strings.SplitN(r.Port, ":", 2)[0]); err != nil {
			r.Port = to // service names such as "OpenSSH"
		}
		r.SSH = strings.Contains(strings.ToLower(to), "ssh") || touchesSSH(r.Port)
		out = append(out, r)
	}
	return out, enabled, nil
}

func rawRules(ctx context.Context, engine string) ([]fwRule, bool, error) {
	var b []byte
	var err error
	if engine == "nftables" {
		b, err = runPriv(ctx, "nft", "list", "ruleset")
	} else {
		b, err = runPriv(ctx, "iptables", "-S")
	}
	if err != nil {
		return nil, false, err
	}
	out := []fwRule{}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || (engine == "nftables" && !strings.Contains(t, " accept") && !strings.Contains(t, " drop") && !strings.Contains(t, " reject")) ||
			(engine == "iptables" && !strings.HasPrefix(t, "-A ")) {
			continue
		}
		n++
		r := fwRule{ID: fmt.Sprintf("%s:%d", engine, n), Engine: engine, Raw: t, Direction: "in", Proto: "any"}
		switch {
		case strings.Contains(t, "accept") || strings.Contains(t, "ACCEPT"):
			r.Action = "allow"
		case strings.Contains(t, "reject") || strings.Contains(t, "REJECT"):
			r.Action = "reject"
		default:
			r.Action = "deny"
		}
		if m := regexp.MustCompile(`dport (\d+(?:[:-]\d+)?)|--dport (\d+(?::\d+)?)`).FindStringSubmatch(t); m != nil {
			r.Port = m[1] + m[2]
			r.SSH = touchesSSH(strings.ReplaceAll(r.Port, "-", ":"))
		}
		out = append(out, r)
	}
	return out, n > 0, nil
}

func runFirewallStatus(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	engine := fwEngine()
	res := map[string]any{"engine": engine, "ssh_ports": sshPorts(), "manageable": engine == "ufw"}
	switch engine {
	case "":
		res["enabled"] = false
		res["message"] = "no supported firewall (ufw, nftables, iptables) was found"
	case "ufw":
		b, err := runPriv(ctx, "ufw", "status", "verbose")
		if err != nil {
			return opResult{}, err
		}
		s := string(b)
		res["enabled"] = strings.Contains(s, "Status: active")
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "Default:") {
				res["default_policy"] = strings.TrimSpace(strings.TrimPrefix(l, "Default:"))
			}
		}
	default:
		rules, enabled, err := rawRules(ctx, engine)
		if err != nil {
			return opResult{}, err
		}
		res["enabled"] = enabled
		res["rule_count"] = len(rules)
		res["message"] = engine + " is inspected read-only; install ufw to manage rules from the dashboard"
	}
	return opResult{Result: res}, nil
}

func runFirewallRules(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	engine := fwEngine()
	var rules []fwRule
	var err error
	switch engine {
	case "":
		rules = []fwRule{}
	case "ufw":
		rules, _, err = ufwRules(ctx)
	default:
		rules, _, err = rawRules(ctx, engine)
	}
	if err != nil {
		return opResult{}, err
	}
	return opResult{Result: map[string]any{"engine": engine, "rules": rules}}, nil
}

func requireUFW() error {
	if fwEngine() != "ufw" {
		return errors.New("firewall changes require ufw; nftables and iptables are inspection-only")
	}
	return nil
}

// apiReachable checks the management connection (agent -> API).
func apiReachable(cfg Config) bool {
	u, err := url.Parse(cfg.API)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	c, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	cl := http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get(strings.TrimRight(cfg.API, "/") + "/healthz")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

type ufwSnapshot struct{ files map[string][]byte }

var ufwFiles = []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf"}

func snapshotUFW() ufwSnapshot {
	s := ufwSnapshot{files: map[string][]byte{}}
	for _, f := range ufwFiles {
		if b, err := os.ReadFile(f); err == nil {
			s.files[f] = b
		}
	}
	return s
}

// restore writes the snapshot back through the privileged helper (the
// sandboxed agent cannot write /etc/ufw) and reloads ufw. It uses its own
// context so a cancelled operation still rolls back.
func (s ufwSnapshot) restore() error {
	rctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for f, b := range s.files {
		if err := privWriteFile(rctx, f, b); err != nil {
			return err
		}
	}
	_, err := runPriv(rctx, "ufw", "reload")
	return err
}

// guarded applies a change and verifies the management connection
// afterwards, restoring the snapshot when it is lost.
func guarded(ctx context.Context, cfg Config, rollback int, progress progressFn, apply func() error) (opResult, error) {
	if rollback <= 0 {
		rollback = 60
	}
	snap := snapshotUFW()
	if len(snap.files) == 0 {
		return opResult{}, errors.New("could not snapshot ufw rules; refusing to change the firewall without a rollback point")
	}
	progress(20, "applying change")
	if err := apply(); err != nil {
		_ = snap.restore()
		return opResult{}, err
	}
	progress(50, fmt.Sprintf("verifying management connection (rollback in %ds)", rollback))
	deadline := time.Now().Add(time.Duration(rollback) * time.Second)
	for time.Now().Before(deadline) {
		sshOK, sshWhy := sshInboundOpen(ctx)
		if !sshOK {
			if err := snap.restore(); err != nil {
				return opResult{}, fmt.Errorf("change blocks inbound SSH (%s) and rollback FAILED: %v", sshWhy, err)
			}
			return opResult{Result: map[string]any{"applied": false, "rolled_back": true}}, fmt.Errorf("change would block inbound SSH (%s); firewall rolled back automatically", sshWhy)
		}
		if apiReachable(cfg) {
			return opResult{Output: "change applied; management connection verified", Result: map[string]any{"applied": true, "verified": true}}, nil
		}
		select {
		case <-ctx.Done():
			_ = snap.restore()
			return opResult{}, errors.New("cancelled; firewall restored")
		case <-time.After(3 * time.Second):
		}
	}
	if err := snap.restore(); err != nil {
		return opResult{}, fmt.Errorf("management connection lost and rollback FAILED: %v", err)
	}
	return opResult{Result: map[string]any{"applied": false, "rolled_back": true}}, errors.New("management connection was lost after the change; firewall rolled back automatically")
}

func runFirewallAdd(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Action, Direction, Proto, Port, Source, Comment string
		Override                                        bool
		RollbackSeconds                                 int `json:"rollback_seconds"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if err := requireUFW(); err != nil {
		return opResult{}, err
	}
	if p.Action != "allow" && p.Action != "deny" && p.Action != "reject" {
		return opResult{}, errors.New("invalid action")
	}
	if p.Direction != "in" && p.Direction != "out" {
		p.Direction = "in"
	}
	if p.Action != "allow" && p.Direction == "in" && touchesSSH(p.Port) && !p.Override {
		return opResult{}, errors.New("this rule would block SSH / the management connection; set override to proceed")
	}
	args := []string{p.Action, p.Direction}
	if p.Source != "" {
		if _, _, err := net.ParseCIDR(p.Source); err != nil && net.ParseIP(p.Source) == nil {
			return opResult{}, errors.New("invalid source")
		}
		args = append(args, "from", p.Source)
	} else {
		args = append(args, "from", "any")
	}
	if p.Port != "" {
		args = append(args, "to", "any", "port", p.Port)
		if p.Proto == "tcp" || p.Proto == "udp" {
			args = append(args, "proto", p.Proto)
		}
	}
	if p.Comment != "" {
		args = append(args, "comment", p.Comment)
	}
	return guarded(ctx, cfg, p.RollbackSeconds, progress, func() error {
		_, err := runPriv(ctx, "ufw", args...)
		return err
	})
}

func runFirewallDelete(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		ID              string `json:"id"`
		Override        bool   `json:"override"`
		RollbackSeconds int    `json:"rollback_seconds"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if err := requireUFW(); err != nil {
		return opResult{}, err
	}
	num, ok := strings.CutPrefix(p.ID, "ufw:")
	n, err := strconv.Atoi(num)
	if !ok || err != nil || n < 1 {
		return opResult{}, errors.New("only ufw rules can be deleted")
	}
	rules, _, err := ufwRules(ctx)
	if err != nil {
		return opResult{}, err
	}
	var target *fwRule
	for i := range rules {
		if rules[i].ID == p.ID {
			target = &rules[i]
		}
	}
	if target == nil {
		return opResult{}, errors.New("rule not found; refresh the rule list")
	}
	if target.SSH && target.Action == "allow" && !p.Override {
		return opResult{}, errors.New("this rule allows SSH; deleting it may lock you out. Set override to proceed")
	}
	return guarded(ctx, cfg, p.RollbackSeconds, progress, func() error {
		_, err := runPriv(ctx, "ufw", "--force", "delete", strconv.Itoa(n))
		return err
	})
}

func runFirewallToggle(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p struct {
		Enabled         bool `json:"enabled"`
		Override        bool `json:"override"`
		RollbackSeconds int  `json:"rollback_seconds"`
	}
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}
	if err := requireUFW(); err != nil {
		return opResult{}, err
	}
	if !p.Enabled {
		if _, err := runPriv(ctx, "ufw", "disable"); err != nil {
			return opResult{}, err
		}
		return opResult{Output: "firewall disabled", Result: map[string]any{"enabled": false}}, nil
	}
	rules, _, err := ufwRules(ctx)
	if err != nil {
		return opResult{}, err
	}
	hasSSH := false
	for _, r := range rules {
		if r.SSH && (r.Action == "allow" || r.Action == "limit") {
			hasSSH = true
		}
	}
	if !hasSSH && !p.Override {
		return opResult{}, errors.New("no rule allows SSH; enabling the firewall may lock you out. Add an SSH allow rule or set override")
	}
	return guarded(ctx, cfg, p.RollbackSeconds, progress, func() error {
		_, err := runPriv(ctx, "ufw", "--force", "enable")
		return err
	})
}

// sshInboundOpen evaluates the active ufw ruleset the way ufw does (first
// matching inbound rule wins, then the default incoming policy) and reports
// whether new inbound connections to the SSH port are still accepted. The
// management-connection check alone is not enough: the agent's connection
// is outbound and survives rules that lock out SSH.
func sshInboundOpen(ctx context.Context) (bool, string) {
	rules, enabled, err := ufwRules(ctx)
	if err != nil {
		return false, "could not read firewall rules: " + err.Error()
	}
	if !enabled {
		return true, "firewall disabled"
	}
	for _, r := range rules {
		if r.Direction != "in" || !r.SSH {
			continue
		}
		switch r.Action {
		case "allow", "limit":
			return true, "allowed by " + r.Raw
		default:
			return false, "blocked by " + r.Raw
		}
	}
	b, err := runPriv(ctx, "ufw", "status", "verbose")
	if err != nil {
		return false, "could not read default policy"
	}
	if strings.Contains(string(b), "allow (incoming)") {
		return true, "default incoming policy is allow"
	}
	return false, "no rule allows SSH and the default incoming policy is deny"
}
