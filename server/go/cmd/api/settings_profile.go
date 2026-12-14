package main

import (
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/mood810/hostkit/server/go/internal/store"
)

var (
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	// Known operational restrictions the dashboard and API honour.
	knownRestrictions = map[string]bool{
		"no_reboot": true, "no_package_changes": true, "no_user_changes": true,
		"no_firewall_changes": true, "read_only_files": true, "maintenance_window_only": true,
	}
	backupPrefs = map[string]bool{"": true, "none": true, "daily": true, "weekly": true, "monthly": true}
)

// validateProfile checks the Phase 5 profile, filesystem and maintenance fields.
func validateProfile(in *store.ServerSettings) error {
	in.Hostname = strings.TrimSpace(in.Hostname)
	if in.Hostname != "" && (len(in.Hostname) > 253 || !hostnamePattern.MatchString(in.Hostname)) {
		return errors.New("invalid hostname")
	}
	for _, f := range []*string{&in.Purpose, &in.ServerGroup, &in.Provider, &in.Location, &in.MaintenanceWindow} {
		*f = strings.TrimSpace(*f)
		if len(*f) > 100 {
			return errors.New("profile fields are limited to 100 characters")
		}
	}
	in.Timezone = strings.TrimSpace(in.Timezone)
	if in.Timezone != "" {
		if _, err := time.LoadLocation(in.Timezone); err != nil {
			return fmt.Errorf("unknown time zone %q", in.Timezone)
		}
	}
	if !backupPrefs[in.BackupPreference] {
		return errors.New("backup preference must be none, daily, weekly or monthly")
	}
	ips, err := cleanList(in.ExtraIPs, 32, func(s string) error {
		if net.ParseIP(s) == nil {
			if _, _, err := net.ParseCIDR(s); err != nil {
				return fmt.Errorf("invalid IP address %q", s)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	roots, err := cleanList(in.FileRoots, 32, func(s string) error {
		if !strings.HasPrefix(s, "/") || strings.Contains(s, "..") || strings.ContainsRune(s, 0) || path.Clean(s) != s {
			return fmt.Errorf("file root %q must be a clean absolute path", s)
		}
		for _, blocked := range []string{"/proc", "/sys", "/dev"} {
			if s == blocked || strings.HasPrefix(s, blocked+"/") {
				return fmt.Errorf("%s cannot be a file root", s)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	restr, err := cleanList(in.Restrictions, 16, func(s string) error {
		if !knownRestrictions[s] {
			return fmt.Errorf("unknown restriction %q", s)
		}
		return nil
	})
	if err != nil {
		return err
	}
	in.ExtraIPs, in.FileRoots, in.Restrictions = ips, roots, restr
	return nil
}

func cleanList(in []string, max int, check func(string) error) ([]string, error) {
	if len(in) > max {
		return nil, fmt.Errorf("at most %d entries", max)
	}
	out, seen := []string{}, map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		if err := check(v); err != nil {
			return nil, err
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

// blockedByRestriction returns the operational restriction that forbids an
// operation type, or "" when it is allowed.
func blockedByRestriction(typ string, restrictions []string) string {
	has := map[string]bool{}
	for _, r := range restrictions {
		has[r] = true
	}
	switch {
	case has["no_reboot"] && (typ == "system.reboot" || typ == "system.shutdown"):
		return "no_reboot"
	case has["no_package_changes"] && (typ == "package.install" || typ == "package.remove" || typ == "package.upgrade"):
		return "no_package_changes"
	case has["no_user_changes"] && (strings.HasPrefix(typ, "user.") || strings.HasPrefix(typ, "group.")) && !strings.HasSuffix(typ, ".list"):
		return "no_user_changes"
	case has["no_firewall_changes"] && (typ == "firewall.add_rule" || typ == "firewall.delete_rule" || typ == "firewall.toggle"):
		return "no_firewall_changes"
	case has["read_only_files"] && strings.HasPrefix(typ, "file.") && !readOnlyFileOp(typ):
		return "read_only_files"
	}
	return ""
}

func readOnlyFileOp(typ string) bool {
	switch typ {
	case "file.list", "file.read", "file.stat", "file.dirsize":
		return true
	}
	return false
}
