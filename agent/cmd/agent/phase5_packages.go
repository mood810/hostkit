package main

// Phase 5: package management for APT, DNF, YUM and Zypper. Package names are
// validated by the API and again here; protected packages are never removed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

func init() {
	handlers["package.list"] = runPackageList
	handlers["package.check_updates"] = runPackageCheckUpdates
	handlers["package.reboot_required"] = runPackageRebootRequired
	handlers["package.install"] = runPackageInstall
	handlers["package.remove"] = runPackageRemove
	handlers["package.upgrade"] = runPackageUpgrade
}

var pkgNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:~-]{0,127}$`)

// Mirrors backend operations.ProtectedPackages (fail-closed prefix match).
var agentProtectedPackages = []string{
	"linux-image", "linux-generic", "linux-signed", "linux-modules", "kernel", "kernel-core", "kernel-default",
	"systemd", "systemd-sysv", "libsystemd0", "libc6", "libc-bin", "glibc", "glibc-common",
	"openssh-server", "openssh", "openssh-clients", "ssh", "sshd",
	"sudo", "apt", "dpkg", "dnf", "yum", "rpm", "zypper", "libzypp",
	"bash", "coreutils", "util-linux", "passwd", "login", "shadow", "shadow-utils",
	"base-files", "grub", "grub2", "grub-pc", "grub-efi", "shim", "edgicode-agent",
}

func isProtectedPkg(name string) bool {
	n := strings.ToLower(strings.SplitN(name, ":", 2)[0])
	for _, p := range agentProtectedPackages {
		if n == p || strings.HasPrefix(n, p+"-") {
			return true
		}
	}
	return false
}

type pkgParams struct {
	Packages []string `json:"packages"`
	Purge    bool     `json:"purge"`
}

type pkgInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
	Summary string `json:"summary,omitempty"`
}

type pkgUpdate struct {
	Name       string `json:"name"`
	Current    string `json:"current,omitempty"`
	Available  string `json:"available"`
	Repository string `json:"repository,omitempty"`
	Security   bool   `json:"security"`
}

func packageManager() (string, error) {
	for _, m := range []string{"apt-get", "dnf", "yum", "zypper"} {
		if _, err := exec.LookPath(m); err == nil {
			return m, nil
		}
	}
	return "", errors.New("no supported package manager (apt, dnf, yum, zypper) found")
}

func decodePkgs(params json.RawMessage, allowEmpty, remove bool) (pkgParams, error) {
	var p pkgParams
	if err := decodeAdmin(params, &p); err != nil {
		return p, err
	}
	if len(p.Packages) == 0 && !allowEmpty {
		return p, errors.New("at least one package is required")
	}
	if len(p.Packages) > 100 {
		return p, errors.New("at most 100 packages per operation")
	}
	for _, n := range p.Packages {
		if !pkgNamePattern.MatchString(n) {
			return p, fmt.Errorf("invalid package name %q", n)
		}
		if remove && isProtectedPkg(n) {
			return p, fmt.Errorf("%s is protected and cannot be removed", n)
		}
	}
	return p, nil
}

func runPackageList(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	mgr, err := packageManager()
	if err != nil {
		return opResult{}, err
	}
	var out []byte
	var pkgs []pkgInfo
	if mgr == "apt-get" {
		out, err = runFixed(ctx, "dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${binary:Summary}\n")
		if err != nil {
			return opResult{}, err
		}
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.SplitN(l, "\t", 5)
			if len(f) < 5 || !strings.HasPrefix(f[3], "ii") {
				continue
			}
			pkgs = append(pkgs, pkgInfo{Name: f[0], Version: f[1], Arch: f[2], Summary: f[4]})
		}
	} else {
		out, err = runFixed(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SUMMARY}\n")
		if err != nil {
			return opResult{}, err
		}
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.SplitN(l, "\t", 4)
			if len(f) < 4 {
				continue
			}
			pkgs = append(pkgs, pkgInfo{Name: f[0], Version: strings.TrimPrefix(f[1], "0:"), Arch: f[2], Summary: f[3]})
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	if pkgs == nil {
		pkgs = []pkgInfo{}
	}
	return opResult{Result: map[string]any{"manager": mgr, "packages": pkgs, "total": len(pkgs)}}, nil
}

var aptListLine = regexp.MustCompile(`^(\S+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: ([^\]]+)\])?`)

func runPackageCheckUpdates(ctx context.Context, cfg Config, _ json.RawMessage, progress progressFn) (opResult, error) {
	mgr, err := packageManager()
	if err != nil {
		return opResult{}, err
	}
	updates := []pkgUpdate{}
	switch mgr {
	case "apt-get":
		progress(20, "refreshing package lists")
		if _, err := runPriv(ctx, "apt-get", "update", "-qq"); err != nil {
			return opResult{}, err
		}
		out, err := runPriv(ctx, "apt", "list", "--upgradable")
		if err != nil {
			return opResult{}, err
		}
		for _, l := range strings.Split(string(out), "\n") {
			m := aptListLine.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			updates = append(updates, pkgUpdate{Name: m[1], Repository: m[2], Available: m[3], Current: m[5], Security: strings.Contains(m[2], "-security")})
		}
	case "dnf", "yum":
		progress(20, "checking repositories")
		out, _ := runPriv(ctx, mgr, "-q", "check-update") // exits 100 when updates exist
		sec := map[string]bool{}
		if so, err := runPriv(ctx, mgr, "-q", "updateinfo", "list", "security"); err == nil {
			for _, l := range strings.Split(string(so), "\n") {
				f := strings.Fields(l)
				if len(f) >= 3 {
					sec[rpmBaseName(f[2])] = true
				}
			}
		}
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Fields(l)
			if len(f) != 3 || strings.HasPrefix(l, " ") || strings.EqualFold(f[0], "Obsoleting") {
				continue
			}
			name := f[0]
			if i := strings.LastIndex(name, "."); i > 0 {
				name = name[:i]
			}
			updates = append(updates, pkgUpdate{Name: name, Available: f[1], Repository: f[2], Security: sec[name]})
		}
	case "zypper":
		out, err := runPriv(ctx, "zypper", "--non-interactive", "--quiet", "list-updates")
		if err != nil {
			return opResult{}, err
		}
		sec := map[string]bool{}
		if so, err := runPriv(ctx, "zypper", "--non-interactive", "--quiet", "list-patches", "--category", "security"); err == nil {
			_ = so // patches are not per-package; keep flag off unless names match
		}
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Split(l, "|")
			if len(f) < 6 || strings.TrimSpace(f[0]) != "v" {
				continue
			}
			n := strings.TrimSpace(f[2])
			updates = append(updates, pkgUpdate{Name: n, Repository: strings.TrimSpace(f[1]), Current: strings.TrimSpace(f[3]), Available: strings.TrimSpace(f[4]), Security: sec[n]})
		}
	}
	secCount := 0
	for _, u := range updates {
		if u.Security {
			secCount++
		}
	}
	reboot, _ := rebootRequired(ctx)
	return opResult{Result: map[string]any{"manager": mgr, "updates": updates, "total": len(updates), "security": secCount, "reboot_required": reboot}}, nil
}

func rpmBaseName(nevra string) string {
	// name-version-release.arch -> name
	s := nevra
	if i := strings.LastIndex(s, "."); i > 0 {
		s = s[:i]
	}
	for k := 0; k < 2; k++ {
		if i := strings.LastIndex(s, "-"); i > 0 {
			s = s[:i]
		}
	}
	return s
}

func rebootRequired(ctx context.Context) (bool, []string) {
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		var pk []string
		if b, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if l != "" {
					pk = append(pk, l)
				}
			}
		}
		return true, pk
	}
	if _, err := exec.LookPath("needs-restarting"); err == nil {
		if _, err := runFixed(ctx, "needs-restarting", "-r"); err != nil {
			var ce *cmdError
			if errors.As(err, &ce) {
				return true, nil
			}
		}
	}
	return false, nil
}

func runPackageRebootRequired(ctx context.Context, cfg Config, _ json.RawMessage, _ progressFn) (opResult, error) {
	r, pk := rebootRequired(ctx)
	if pk == nil {
		pk = []string{}
	}
	return opResult{Result: map[string]any{"reboot_required": r, "packages": pk}}, nil
}

func pkgCmd(mgr, verb string, p pkgParams) []string {
	switch mgr {
	case "apt-get":
		args := []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confold"}
		switch verb {
		case "install":
			args = append(args, "install")
		case "remove":
			if p.Purge {
				args = append(args, "purge")
			} else {
				args = append(args, "remove")
			}
		case "upgrade":
			if len(p.Packages) == 0 {
				args = append(args, "upgrade")
			} else {
				args = append(args, "install", "--only-upgrade")
			}
		}
		return append(args, p.Packages...)
	case "zypper":
		args := []string{"--non-interactive"}
		switch verb {
		case "install":
			args = append(args, "install")
		case "remove":
			args = append(args, "remove")
		case "upgrade":
			args = append(args, "update")
		}
		return append(args, p.Packages...)
	default: // dnf, yum
		args := []string{"-y"}
		switch verb {
		case "install":
			args = append(args, "install")
		case "remove":
			args = append(args, "remove")
		case "upgrade":
			args = append(args, "upgrade")
		}
		return append(args, p.Packages...)
	}
}

func runPkgChange(ctx context.Context, params json.RawMessage, verb string, allowEmpty, remove bool, progress progressFn) (opResult, error) {
	p, err := decodePkgs(params, allowEmpty, remove)
	if err != nil {
		return opResult{}, err
	}
	mgr, err := packageManager()
	if err != nil {
		return opResult{}, err
	}
	progress(10, verb+" running")
	out, err := privExec(ctx, privOpts{Env: []string{"DEBIAN_FRONTEND=noninteractive"}, Combined: true}, mgr, pkgCmd(mgr, verb, p)...)
	if err != nil {
		return opResult{Output: limit(string(out), maxOutput)}, err
	}
	reboot, _ := rebootRequired(ctx)
	return opResult{Output: limit(string(out), maxOutput), Result: map[string]any{"manager": mgr, "action": verb, "packages": p.Packages, "reboot_required": reboot}}, nil
}

func runPackageInstall(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	return runPkgChange(ctx, params, "install", false, false, pr)
}

func runPackageRemove(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	return runPkgChange(ctx, params, "remove", false, true, pr)
}

func runPackageUpgrade(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	return runPkgChange(ctx, params, "upgrade", true, false, pr)
}
