package operations

// Phase 5: power management, packages, users & groups and firewall.
//
// Every mutating type here is Privileged: the agent runs it through its
// privileged helper (a transient systemd unit, or "sudo -n" for non-root
// agents) with a fixed argument list. Parameters are validated here and again
// on the agent; package names, user names, ports and CIDRs are matched
// against strict patterns so nothing ever reaches a shell.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Phase 5 limits.
const (
	MaxPowerDelaySeconds = 7 * 24 * 3600
	MaxReasonLen         = 200
	MaxPackagesPerOp     = 50
	MaxSSHKeyLen         = 8 << 10
	MaxRollbackSeconds   = 300
	DefaultRollback      = 60
)

var (
	packagePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,127}$`)
	userPattern     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	shellPattern    = regexp.MustCompile(`^/[A-Za-z0-9/_.-]{1,63}$`)
	sshKeyPattern   = regexp.MustCompile(`^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]{16,}( [ -~]{0,200})?$`)
	ruleIDPattern   = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,64}$`)
	portSpecPattern = regexp.MustCompile(`^[0-9]{1,5}([:-][0-9]{1,5})?$`)
)

// AllowedShells are the login shells selectable when creating users.
var AllowedShells = map[string]bool{"/bin/bash": true, "/bin/zsh": true, "/bin/sh": true, "/usr/sbin/nologin": true, "/sbin/nologin": true, "/usr/bin/zsh": true, "/usr/bin/bash": true, "/bin/false": true}

// ProtectedPackages may never be removed through the dashboard. Names are
// matched exactly and as prefixes followed by "-" or ":" (e.g. linux-image-6.8).
var ProtectedPackages = []string{
	"linux-image", "linux-generic", "linux-signed", "linux-modules", "kernel", "kernel-core", "kernel-default",
	"systemd", "systemd-sysv", "libsystemd0", "libc6", "libc-bin", "glibc", "glibc-common",
	"openssh-server", "openssh", "openssh-clients", "ssh", "sshd",
	"sudo", "apt", "dpkg", "dnf", "yum", "rpm", "zypper", "libzypp",
	"bash", "coreutils", "util-linux", "passwd", "login", "shadow", "shadow-utils",
	"base-files", "grub", "grub2", "grub-pc", "grub-efi", "shim", "hostkit-agent",
}

// IsProtectedPackage reports whether a package must not be removed.
func IsProtectedPackage(name string) bool {
	n := strings.ToLower(strings.SplitN(name, ":", 2)[0])
	for _, p := range ProtectedPackages {
		if n == p || strings.HasPrefix(n, p+"-") {
			// "linux-image" also protects linux-image-6.8.0-31-generic.
			// Prefix matching is deliberately fail-closed.
			return true
		}
	}
	return false
}

// PowerParams schedule a reboot or shutdown.
type PowerParams struct {
	DelaySeconds int    `json:"delay_seconds"`
	Reason       string `json:"reason,omitempty"`
}

type PackagesParams struct {
	Packages []string `json:"packages"`
	Purge    bool     `json:"purge,omitempty"`
}

type UserNameParams struct {
	Username string `json:"username"`
}

type UserCreateParams struct {
	Username     string   `json:"username"`
	Comment      string   `json:"comment,omitempty"`
	Shell        string   `json:"shell"`
	CreateHome   bool     `json:"create_home"`
	PrimaryGroup string   `json:"primary_group,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	SSHKey       string   `json:"ssh_key,omitempty"`
}

type UserDeleteParams struct {
	Username   string `json:"username"`
	RemoveHome bool   `json:"remove_home,omitempty"`
}

type GroupCreateParams struct {
	Name string `json:"name"`
	GID  int    `json:"gid,omitempty"`
}

type GroupMembersParams struct {
	Group  string   `json:"group"`
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
}

// FirewallRuleParams describe a rule to add.
type FirewallRuleParams struct {
	Action          string `json:"action"`    // allow | deny | reject
	Direction       string `json:"direction"` // in | out
	Proto           string `json:"proto"`     // tcp | udp | any
	Port            string `json:"port,omitempty"`
	Source          string `json:"source,omitempty"`
	Comment         string `json:"comment,omitempty"`
	Override        bool   `json:"override,omitempty"`
	RollbackSeconds int    `json:"rollback_seconds,omitempty"`
}

type FirewallDeleteParams struct {
	ID              string `json:"id"`
	Override        bool   `json:"override,omitempty"`
	RollbackSeconds int    `json:"rollback_seconds,omitempty"`
}

type FirewallToggleParams struct {
	Enabled         bool `json:"enabled"`
	Override        bool `json:"override,omitempty"`
	RollbackSeconds int  `json:"rollback_seconds,omitempty"`
}

func init() {
	ro := func(t, title, desc string, v func(json.RawMessage) (json.RawMessage, error), timeout time.Duration) Definition {
		return Definition{Type: t, Title: title, Description: desc, ReadOnly: true, DefaultTimeout: timeout, MaxTimeout: 2 * timeout, validate: v}
	}
	priv := func(t, title, desc string, destructive bool, v func(json.RawMessage) (json.RawMessage, error), def, max time.Duration) Definition {
		return Definition{Type: t, Title: title, Description: desc, Destructive: destructive, Privileged: true, DefaultTimeout: def, MaxTimeout: max, validate: v}
	}
	for _, d := range []Definition{
		priv("system.reboot", "Reboot server", "Schedules a reboot (immediately or after a delay) with a reason. Progress is verified until the agent reconnects.", true, validatePower, time.Minute, 2*time.Minute),
		priv("system.shutdown", "Shut down server", "Schedules a power-off (immediately or after a delay) with a reason.", true, validatePower, time.Minute, 2*time.Minute),
		priv("system.cancel_shutdown", "Cancel scheduled shutdown", "Cancels a scheduled reboot or shutdown.", false, noParams, time.Minute, 2*time.Minute),
		{Type: "agent.restart", Title: "Restart agent", Description: "Restarts the agent process; the service manager starts it again.", Destructive: true,
			DefaultTimeout: 30 * time.Second, MaxTimeout: time.Minute, validate: noParams},

		ro("package.list", "List installed packages", "Lists installed packages with version, architecture and summary.", noParams, 2*time.Minute),
		ro("package.check_updates", "Check for updates", "Lists available package updates and flags security updates.", noParams, 5*time.Minute),
		ro("package.reboot_required", "Reboot required", "Reports whether installed updates require a reboot.", noParams, time.Minute),
		priv("package.upgrade", "Upgrade packages", "Upgrades the given packages, or every package when none are given.", true, validatePackagesOrAll, 30*time.Minute, 60*time.Minute),
		priv("package.install", "Install packages", "Installs the given packages.", false, validatePackages, 20*time.Minute, 60*time.Minute),
		priv("package.remove", "Remove packages", "Removes the given packages. Kernel, systemd, libc, SSH, package managers and the agent are protected.", true, validatePackageRemove, 20*time.Minute, 60*time.Minute),

		ro("user.list", "List users", "Lists local accounts with UID, groups, shell, lock state, sudo membership and last login.", noParams, time.Minute),
		ro("group.list", "List groups", "Lists local groups with GID and members.", noParams, time.Minute),
		priv("user.create", "Create user", "Creates a local user with a shell, home directory, groups and an optional SSH key.", false, validateUserCreate, time.Minute, 5*time.Minute),
		priv("user.delete", "Delete user", "Deletes a local user (optionally with the home directory). root, system accounts and logged-in users are refused.", true, validateUserDelete, time.Minute, 5*time.Minute),
		priv("user.lock", "Lock user", "Locks the password of a local user. root, system accounts and logged-in users are refused.", true, validateUserName, time.Minute, 2*time.Minute),
		priv("user.unlock", "Unlock user", "Unlocks the password of a local user.", false, validateUserName, time.Minute, 2*time.Minute),
		priv("group.create", "Create group", "Creates a local group.", false, validateGroupCreate, time.Minute, 2*time.Minute),
		priv("group.modify_members", "Change group members", "Adds users to or removes users from a group.", true, validateGroupMembers, time.Minute, 5*time.Minute),

		ro("firewall.status", "Firewall status", "Detects UFW, nftables or iptables and reports whether it is enabled and the default policies.", noParams, time.Minute),
		ro("firewall.rules", "Firewall rules", "Lists active firewall rules.", noParams, time.Minute),
		priv("firewall.add_rule", "Add firewall rule", "Adds a rule. Rules that would block SSH or the management connection are refused without an override, and are rolled back automatically if the API becomes unreachable.", true, validateFirewallRule, 2*time.Minute, 10*time.Minute),
		priv("firewall.delete_rule", "Delete firewall rule", "Deletes a rule. Removing a rule that allows SSH needs an override. Rolled back automatically if the API becomes unreachable.", true, validateFirewallDelete, 2*time.Minute, 10*time.Minute),
		priv("firewall.toggle", "Enable or disable firewall", "Enables or disables the firewall. Enabling without an SSH allow rule is refused without an override.", true, validateFirewallToggle, 2*time.Minute, 10*time.Minute),
	} {
		registry[d.Type] = d
	}
}

func cleanReason(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxReasonLen || !printable(s) {
		return "", fmt.Errorf("reason must be at most %d printable characters", MaxReasonLen)
	}
	return s, nil
}

func validatePower(p json.RawMessage) (json.RawMessage, error) {
	var v PowerParams
	if !isEmpty(p) {
		if err := decodeStrict(p, &v); err != nil {
			return nil, err
		}
	}
	if v.DelaySeconds < 0 || v.DelaySeconds > MaxPowerDelaySeconds {
		return nil, fmt.Errorf("delay_seconds must be between 0 and %d", MaxPowerDelaySeconds)
	}
	var err error
	if v.Reason, err = cleanReason(v.Reason); err != nil {
		return nil, err
	}
	return marshal(v)
}

// CleanPackages validates and de-duplicates package names.
func CleanPackages(in []string, allowEmpty bool) ([]string, error) {
	if len(in) == 0 && !allowEmpty {
		return nil, errors.New("at least one package is required")
	}
	if len(in) > MaxPackagesPerOp {
		return nil, fmt.Errorf("at most %d packages per operation", MaxPackagesPerOp)
	}
	seen := map[string]bool{}
	out := []string{}
	for _, n := range in {
		n = strings.TrimSpace(n)
		if !packagePattern.MatchString(n) {
			return nil, fmt.Errorf("invalid package name %q", n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func validatePackagesWith(p json.RawMessage, allowEmpty, remove bool) (json.RawMessage, error) {
	var v PackagesParams
	if !(allowEmpty && isEmpty(p)) {
		if err := decodeStrict(p, &v); err != nil {
			return nil, err
		}
	}
	if v.Purge && !remove {
		return nil, errors.New("purge is only valid for package.remove")
	}
	var err error
	if v.Packages, err = CleanPackages(v.Packages, allowEmpty); err != nil {
		return nil, err
	}
	if remove {
		for _, n := range v.Packages {
			if IsProtectedPackage(n) {
				return nil, fmt.Errorf("%s is an essential package and cannot be removed", n)
			}
		}
	}
	return marshal(v)
}

func validatePackages(p json.RawMessage) (json.RawMessage, error) {
	return validatePackagesWith(p, false, false)
}
func validatePackagesOrAll(p json.RawMessage) (json.RawMessage, error) {
	return validatePackagesWith(p, true, false)
}
func validatePackageRemove(p json.RawMessage) (json.RawMessage, error) {
	return validatePackagesWith(p, false, true)
}

// CleanUserName validates a POSIX account or group name.
func CleanUserName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if !userPattern.MatchString(n) {
		return "", fmt.Errorf("invalid name %q (lowercase letters, digits, _ and -, up to 32 characters)", n)
	}
	return n, nil
}

func cleanNames(in []string) ([]string, error) {
	if len(in) > 64 {
		return nil, errors.New("too many names")
	}
	out := []string{}
	seen := map[string]bool{}
	for _, n := range in {
		c, err := CleanUserName(n)
		if err != nil {
			return nil, err
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func validateUserName(p json.RawMessage) (json.RawMessage, error) {
	var v UserNameParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Username, err = CleanUserName(v.Username); err != nil {
		return nil, err
	}
	if v.Username == "root" {
		return nil, errors.New("the root account cannot be changed")
	}
	return marshal(v)
}

func validateUserCreate(p json.RawMessage) (json.RawMessage, error) {
	var v UserCreateParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Username, err = CleanUserName(v.Username); err != nil {
		return nil, err
	}
	if v.Shell == "" {
		v.Shell = "/bin/bash"
	}
	if !AllowedShells[v.Shell] || !shellPattern.MatchString(v.Shell) {
		return nil, errors.New("shell must be /bin/bash, /bin/zsh, /bin/sh or /usr/sbin/nologin")
	}
	v.Comment = strings.TrimSpace(v.Comment)
	if utf8.RuneCountInString(v.Comment) > 100 || !printable(v.Comment) || strings.ContainsAny(v.Comment, ":,=") {
		return nil, errors.New("comment must be at most 100 printable characters without ':', ',' or '='")
	}
	if v.PrimaryGroup != "" {
		if v.PrimaryGroup, err = CleanUserName(v.PrimaryGroup); err != nil {
			return nil, err
		}
	}
	if v.Groups, err = cleanNames(v.Groups); err != nil {
		return nil, err
	}
	v.SSHKey = strings.TrimSpace(v.SSHKey)
	if v.SSHKey != "" && (len(v.SSHKey) > MaxSSHKeyLen || !sshKeyPattern.MatchString(v.SSHKey)) {
		return nil, errors.New("ssh_key must be a single OpenSSH public key line")
	}
	if v.SSHKey != "" && !v.CreateHome {
		return nil, errors.New("an SSH key needs a home directory (create_home)")
	}
	return marshal(v)
}

func validateUserDelete(p json.RawMessage) (json.RawMessage, error) {
	var v UserDeleteParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Username, err = CleanUserName(v.Username); err != nil {
		return nil, err
	}
	if v.Username == "root" {
		return nil, errors.New("the root account cannot be deleted")
	}
	return marshal(v)
}

func validateGroupCreate(p json.RawMessage) (json.RawMessage, error) {
	var v GroupCreateParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Name, err = CleanUserName(v.Name); err != nil {
		return nil, err
	}
	if v.GID != 0 && (v.GID < 1000 || v.GID > 60000) {
		return nil, errors.New("gid must be between 1000 and 60000")
	}
	return marshal(v)
}

func validateGroupMembers(p json.RawMessage) (json.RawMessage, error) {
	var v GroupMembersParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Group, err = CleanUserName(v.Group); err != nil {
		return nil, err
	}
	if v.Add, err = cleanNames(v.Add); err != nil {
		return nil, err
	}
	if v.Remove, err = cleanNames(v.Remove); err != nil {
		return nil, err
	}
	if len(v.Add)+len(v.Remove) == 0 {
		return nil, errors.New("nothing to change")
	}
	for _, r := range v.Remove {
		if r == "root" {
			return nil, errors.New("root cannot be removed from groups")
		}
	}
	return marshal(v)
}

// CleanPortSpec validates "22", "8000:8100" or "8000-8100" and returns the
// colon form ("" means any port).
func CleanPortSpec(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if !portSpecPattern.MatchString(s) {
		return "", errors.New("port must be a number or a range like 8000:8100")
	}
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	lo, _ := strconv.Atoi(parts[0])
	hi := lo
	if len(parts) == 2 {
		hi, _ = strconv.Atoi(parts[1])
	}
	if lo < 1 || hi > 65535 || hi < lo {
		return "", errors.New("ports must be between 1 and 65535 and ranges ascending")
	}
	if lo == hi {
		return strconv.Itoa(lo), nil
	}
	return fmt.Sprintf("%d:%d", lo, hi), nil
}

// CleanCIDR validates an IP or CIDR ("" means anywhere) and normalises it.
func CleanCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "any" || s == "anywhere" {
		return "", nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return "", errors.New("source must be an IP address or CIDR such as 203.0.113.0/24")
	}
	return n.String(), nil
}

func cleanRollback(n int) (int, error) {
	if n == 0 {
		return DefaultRollback, nil
	}
	if n < 0 {
		return 0, nil // explicit opt-out: -1
	}
	if n < 15 || n > MaxRollbackSeconds {
		return 0, fmt.Errorf("rollback_seconds must be between 15 and %d (or -1 to disable)", MaxRollbackSeconds)
	}
	return n, nil
}

func validateFirewallRule(p json.RawMessage) (json.RawMessage, error) {
	var v FirewallRuleParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	v.Action, v.Direction, v.Proto = strings.ToLower(v.Action), strings.ToLower(v.Direction), strings.ToLower(v.Proto)
	if v.Action != "allow" && v.Action != "deny" && v.Action != "reject" {
		return nil, errors.New("action must be allow, deny or reject")
	}
	if v.Direction == "" {
		v.Direction = "in"
	}
	if v.Direction != "in" && v.Direction != "out" {
		return nil, errors.New("direction must be in or out")
	}
	if v.Proto == "" {
		v.Proto = "tcp"
	}
	if v.Proto != "tcp" && v.Proto != "udp" && v.Proto != "any" {
		return nil, errors.New("proto must be tcp, udp or any")
	}
	var err error
	if v.Port, err = CleanPortSpec(v.Port); err != nil {
		return nil, err
	}
	if v.Port != "" && v.Proto == "any" {
		return nil, errors.New("a port needs proto tcp or udp")
	}
	if v.Source, err = CleanCIDR(v.Source); err != nil {
		return nil, err
	}
	if v.Port == "" && v.Source == "" && v.Action != "allow" {
		return nil, errors.New("a deny/reject rule needs a port or a source; use the default policy to block everything")
	}
	v.Comment = strings.TrimSpace(v.Comment)
	if len(v.Comment) > 64 || !regexp.MustCompile(`^[A-Za-z0-9 ._/-]*$`).MatchString(v.Comment) {
		return nil, errors.New("comment must be at most 64 letters, digits, spaces or ._/-")
	}
	if v.RollbackSeconds, err = cleanRollback(v.RollbackSeconds); err != nil {
		return nil, err
	}
	return marshal(v)
}

func validateFirewallDelete(p json.RawMessage) (json.RawMessage, error) {
	var v FirewallDeleteParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !ruleIDPattern.MatchString(v.ID) {
		return nil, errors.New("invalid rule id")
	}
	var err error
	if v.RollbackSeconds, err = cleanRollback(v.RollbackSeconds); err != nil {
		return nil, err
	}
	return marshal(v)
}

func validateFirewallToggle(p json.RawMessage) (json.RawMessage, error) {
	var v FirewallToggleParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.RollbackSeconds, err = cleanRollback(v.RollbackSeconds); err != nil {
		return nil, err
	}
	return marshal(v)
}
