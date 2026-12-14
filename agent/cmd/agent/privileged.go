package main

// Privileged helper.
//
// The agent's systemd unit is sandboxed: /usr, /etc and most of /var are
// read-only, the capability set is reduced and memory cannot be both
// writable and executable. That is right for telemetry, logs, services,
// Docker and the file manager, but it makes system changes impossible:
// useradd cannot write /etc/passwd, apt cannot write /var/lib/dpkg, ufw has
// no CAP_NET_ADMIN.
//
// Commands that change the system (package installs, user and group changes,
// firewall changes, reboot/shutdown) and the few reads that need extra
// privileges (firewall rules, package-manager refreshes) therefore run
// through the privileged helper instead of as children of the agent:
//
//	systemd-run  Each command runs in its own short-lived transient unit
//	             started by PID 1, outside the agent's sandbox. The argv is
//	             fixed (never a shell), the environment is fixed, the unit has
//	             a runtime limit derived from the operation deadline and is
//	             stopped when the operation is cancelled, and its output is
//	             piped back. Default on systemd hosts.
//	direct       The agent runs the command itself. Only useful when the agent
//	             is not sandboxed (for example a non-systemd host).
//	off          Privileged operations are disabled. The agent reports
//	             privileged_helper=false and the API never dispatches them.
//	             Default inside containers, where installing packages or adding
//	             users would change the container rather than the server.
//
// PRIVILEGED_HELPER selects the mode: auto (default), systemd-run, direct or
// off. Only allowlisted operation handlers call into the helper; there is no
// generic "run a command" path.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type privMode string

const (
	privOff        privMode = "off"
	privSystemdRun privMode = "systemd-run"
	privDirect     privMode = "direct"
)

// privProbe holds the host facts the mode decision depends on.
type privProbe struct {
	EUID           int
	InContainer    bool
	Systemd        bool // PID 1 is systemd (/run/systemd/system exists)
	HaveSystemdRun bool
}

// choosePrivMode decides the helper mode from PRIVILEGED_HELPER and the host.
// It returns the mode and a human-readable reason.
func choosePrivMode(setting string, p privProbe) (privMode, string) {
	s := strings.ToLower(strings.TrimSpace(setting))
	switch s {
	case "off", "none", "disabled", "false", "0", "no":
		return privOff, "disabled by PRIVILEGED_HELPER"
	case "", "auto", "systemd-run", "direct":
	default:
		return privOff, fmt.Sprintf("unknown PRIVILEGED_HELPER value %q (use auto, systemd-run, direct or off)", setting)
	}
	if p.EUID != 0 {
		return privOff, "the agent is not running as root"
	}
	switch s {
	case "systemd-run":
		if !p.Systemd {
			return privOff, "PRIVILEGED_HELPER=systemd-run but this host is not running systemd"
		}
		if !p.HaveSystemdRun {
			return privOff, "PRIVILEGED_HELPER=systemd-run but systemd-run was not found"
		}
		return privSystemdRun, "transient systemd units (PRIVILEGED_HELPER=systemd-run)"
	case "direct":
		return privDirect, "commands run by the agent process (PRIVILEGED_HELPER=direct)"
	}
	// auto
	if p.InContainer {
		return privOff, "the agent is running in a container; system changes would apply to the container, not the server"
	}
	if p.Systemd {
		if p.HaveSystemdRun {
			return privSystemdRun, "transient systemd units"
		}
		return privOff, "systemd-run was not found (the sandboxed agent cannot change the system without it)"
	}
	return privDirect, "no systemd; commands run by the agent process"
}

var privState struct {
	once   sync.Once
	mode   privMode
	reason string
}

func probePriv() privProbe {
	_, srErr := exec.LookPath("systemd-run")
	return privProbe{
		EUID:           os.Geteuid(),
		InContainer:    exists("/.dockerenv") || exists("/run/.containerenv"),
		Systemd:        exists("/run/systemd/system"),
		HaveSystemdRun: srErr == nil,
	}
}

// privilegedMode returns the helper mode, detecting it once.
func privilegedMode() (privMode, string) {
	privState.once.Do(func() {
		privState.mode, privState.reason = choosePrivMode(os.Getenv("PRIVILEGED_HELPER"), probePriv())
	})
	return privState.mode, privState.reason
}

// privilegedAvailable reports whether privileged operations can run.
func privilegedAvailable() bool {
	m, _ := privilegedMode()
	return m != privOff
}

// privOpts tune a single privileged command.
type privOpts struct {
	Env      []string // extra KEY=VALUE pairs
	Stdin    []byte   // optional standard input
	AsUser   bool     // run as UID/GID instead of root
	UID, GID int
	Combined bool // interleave stdout and stderr (package managers)
}

var privBaseEnv = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}

// runPriv runs a fixed command through the privileged helper.
func runPriv(ctx context.Context, name string, args ...string) ([]byte, error) {
	return privExec(ctx, privOpts{}, name, args...)
}

// privExec runs a fixed command (no shell) through the privileged helper.
// When the helper is off the command runs directly, which is what read-only
// callers want; mutating operations are never dispatched in that state.
func privExec(ctx context.Context, o privOpts, name string, args ...string) ([]byte, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not available to the agent on this server", name)
	}
	env := append(append([]string{}, privBaseEnv...), o.Env...)
	var cmd *exec.Cmd
	mode, _ := privilegedMode()
	if mode == privSystemdRun {
		sr, err := exec.LookPath("systemd-run")
		if err != nil {
			return nil, fmt.Errorf("the privileged helper (systemd-run) is not available: %v", err)
		}
		unit := newPrivUnitName()
		cmd = exec.CommandContext(ctx, sr, systemdRunArgs(unit, bin, args, env, o, privRuntimeLimit(ctx))...)
		cmd.Env = append([]string{}, privBaseEnv...)
		// Killing systemd-run alone would leave the transient unit running, so
		// cancellation stops the unit first.
		cmd.Cancel = func() error {
			stopPrivUnit(unit)
			return cmd.Process.Kill()
		}
		cmd.WaitDelay = 15 * time.Second
	} else {
		cmd = exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		if o.AsUser {
			if err := setCmdCredential(cmd, o.UID, o.GID); err != nil {
				return nil, err
			}
		}
	}
	if o.Stdin != nil {
		cmd.Stdin = bytes.NewReader(o.Stdin)
	}
	var out, stderr bytes.Buffer
	if o.Combined {
		lb := &limitedBuffer{b: &out, n: adminMaxCmdOutput}
		cmd.Stdout, cmd.Stderr = lb, lb
	} else {
		cmd.Stdout = &limitedBuffer{b: &out, n: adminMaxCmdOutput}
		cmd.Stderr = &limitedBuffer{b: &stderr, n: 16 << 10}
	}
	err = cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), ctx.Err()
	}
	if err != nil {
		var msg string
		if o.Combined {
			msg = strings.TrimSpace(out.String())
			if len(msg) > 2000 {
				msg = msg[len(msg)-2000:]
			}
		} else {
			msg = strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = strings.TrimSpace(out.String())
			}
		}
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), &cmdError{msg: limit(msg, 2000), err: err}
	}
	return out.Bytes(), nil
}

// systemdRunArgs builds the systemd-run argument list. bin must be absolute.
// Only options supported since systemd 236 are used (RHEL 8 ships 239).
func systemdRunArgs(unit, bin string, args, env []string, o privOpts, runtimeMax time.Duration) []string {
	a := []string{
		"--quiet", "--wait", "--pipe", "--collect",
		"--unit=" + unit,
		"--description=Edgicode agent privileged operation",
		"--property=KillMode=control-group",
		"--property=TimeoutStopSec=15",
	}
	if runtimeMax > 0 {
		secs := int(math.Ceil(runtimeMax.Seconds()))
		a = append(a, "--property=RuntimeMaxSec="+strconv.Itoa(secs))
	}
	if o.AsUser {
		a = append(a, "--uid="+strconv.Itoa(o.UID), "--gid="+strconv.Itoa(o.GID), "--property=UMask=0077")
	}
	for _, e := range env {
		a = append(a, "--setenv="+e)
	}
	a = append(a, "--", bin)
	return append(a, args...)
}

// privRuntimeLimit bounds the transient unit to the operation deadline (plus
// a small grace period) so it can never outlive the operation for long.
func privRuntimeLimit(ctx context.Context) time.Duration {
	dl, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	d := time.Until(dl) + 10*time.Second
	if d < time.Second {
		d = time.Second
	}
	return d
}

func newPrivUnitName() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("edgicode-op-%d", time.Now().UnixNano())
	}
	return "edgicode-op-" + hex.EncodeToString(b)
}

func stopPrivUnit(unit string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := runFixed(ctx, "systemctl", "stop", "--no-block", "--", unit+".service"); err != nil {
		log.Printf("could not stop privileged unit %s: %v", unit, err)
	}
}

// privWriteFile replaces the contents of an existing or new root-owned file
// through the helper. dd truncates the target and keeps an existing file's
// mode and owner.
func privWriteFile(ctx context.Context, path string, content []byte) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("refusing to write relative path %q", path)
	}
	_, err := privExec(ctx, privOpts{Stdin: content}, "dd", "of="+path, "status=none", "conv=fsync")
	return err
}
