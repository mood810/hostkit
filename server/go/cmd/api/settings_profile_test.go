package main

import (
	"testing"

	"github.com/mood810/hostkit/server/go/internal/store"
)

func TestBlockedByRestriction(t *testing.T) {
	r := []string{"no_reboot", "no_package_changes", "no_user_changes", "no_firewall_changes"}
	for _, typ := range []string{"system.reboot", "system.shutdown", "package.install", "user.create", "group.modify_members", "firewall.toggle"} {
		if blockedByRestriction(typ, r) == "" {
			t.Errorf("%s should be blocked", typ)
		}
	}
	for _, typ := range []string{"package.list", "user.list", "group.list", "firewall.rules"} {
		if blockedByRestriction(typ, r) != "" {
			t.Errorf("%s should be allowed", typ)
		}
	}
}

func TestValidateProfile(t *testing.T) {
	ok := store.ServerSettings{Hostname: "mail-1.example.com", Timezone: "Africa/Kampala", ExtraIPs: []string{"10.0.0.2", "10.0.0.2"}, FileRoots: []string{"/srv"}, BackupPreference: "daily"}
	if err := validateProfile(&ok); err != nil || len(ok.ExtraIPs) != 1 {
		t.Fatalf("valid profile rejected: %v %v", err, ok.ExtraIPs)
	}
	for _, bad := range []store.ServerSettings{
		{Hostname: "bad host"}, {Timezone: "Mars/Base"}, {ExtraIPs: []string{"nope"}},
		{FileRoots: []string{"/proc"}}, {FileRoots: []string{"srv"}}, {Restrictions: []string{"rm_rf"}}, {BackupPreference: "hourly"},
	} {
		b := bad
		if validateProfile(&b) == nil {
			t.Errorf("expected rejection for %+v", bad)
		}
	}
}
