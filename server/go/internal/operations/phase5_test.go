package operations

import (
	"strings"
	"testing"
)

func TestPhase5TypesRegistered(t *testing.T) {
	privileged := []string{"system.reboot", "system.shutdown", "system.cancel_shutdown", "package.upgrade", "package.install", "package.remove",
		"user.create", "user.delete", "user.lock", "user.unlock", "group.create", "group.modify_members",
		"firewall.add_rule", "firewall.delete_rule", "firewall.toggle"}
	for _, typ := range privileged {
		d, ok := Lookup(typ)
		if !ok || !d.Privileged {
			t.Errorf("%s must be registered as privileged", typ)
		}
	}
	for _, typ := range []string{"package.list", "package.check_updates", "package.reboot_required", "user.list", "group.list", "firewall.status", "firewall.rules"} {
		d, ok := Lookup(typ)
		if !ok || !d.ReadOnly || d.Privileged {
			t.Errorf("%s must be read-only and unprivileged", typ)
		}
	}
	for _, typ := range []string{"system.reboot", "system.shutdown", "package.remove", "user.delete", "user.lock", "firewall.add_rule", "firewall.toggle", "agent.restart"} {
		if d, _ := Lookup(typ); !d.Destructive {
			t.Errorf("%s must be destructive", typ)
		}
	}
}

func TestPowerValidation(t *testing.T) {
	valid(t, "system.reboot", `{"delay_seconds":0,"reason":"kernel update"}`)
	valid(t, "system.shutdown", `{}`)
	invalid(t, "system.reboot", `{"delay_seconds":-1}`)
	invalid(t, "system.reboot", `{"delay_seconds":9999999}`)
	invalid(t, "system.reboot", `{"reason":"bad\nline"}`)
	invalid(t, "system.reboot", `{"reason":"`+strings.Repeat("x", 201)+`"}`)
	invalid(t, "system.reboot", `{"command":"rm -rf /"}`)
}

func TestPackageValidation(t *testing.T) {
	valid(t, "package.install", `{"packages":["nginx","libssl3:amd64","g++"]}`)
	valid(t, "package.upgrade", `{}`)
	valid(t, "package.upgrade", `{"packages":["curl"]}`)
	invalid(t, "package.install", `{"packages":[]}`)
	invalid(t, "package.install", `{"packages":["-y"]}`)
	invalid(t, "package.install", `{"packages":["nginx; rm -rf /"]}`)
	invalid(t, "package.install", `{"packages":["a b"]}`)
	for _, p := range []string{"openssh-server", "systemd", "libc6", "linux-image-6.8.0-31-generic", "kernel-core", "hostkit-agent", "glibc", "sudo"} {
		invalid(t, "package.remove", `{"packages":["`+p+`"]}`)
	}
	valid(t, "package.remove", `{"packages":["nginx"],"purge":true}`)
	invalid(t, "package.install", `{"packages":["nginx"],"purge":true}`)
}

func TestUserValidation(t *testing.T) {
	got := string(valid(t, "user.create", `{"username":"deploy","shell":"/bin/bash","create_home":true,"groups":["sudo","docker"],"ssh_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789 me@laptop"}`))
	if !strings.Contains(got, `"deploy"`) {
		t.Fatal(got)
	}
	invalid(t, "user.create", `{"username":"Deploy","shell":"/bin/bash"}`)
	invalid(t, "user.create", `{"username":"deploy","shell":"/bin/evil"}`)
	invalid(t, "user.create", `{"username":"deploy","shell":"/bin/bash","ssh_key":"not a key"}`)
	invalid(t, "user.create", `{"username":"deploy","shell":"/bin/bash","ssh_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample0123456789"}`)
	invalid(t, "user.create", `{"username":"deploy","shell":"/bin/bash","comment":"a:b"}`)
	invalid(t, "user.delete", `{"username":"root"}`)
	invalid(t, "user.lock", `{"username":"root"}`)
	invalid(t, "user.lock", `{"username":"../etc"}`)
	valid(t, "user.delete", `{"username":"deploy","remove_home":true}`)
	invalid(t, "group.modify_members", `{"group":"sudo"}`)
	invalid(t, "group.modify_members", `{"group":"wheel","remove":["root"]}`)
	invalid(t, "group.create", `{"name":"ops","gid":10}`)
}

func TestFirewallValidation(t *testing.T) {
	got := string(valid(t, "firewall.add_rule", `{"action":"ALLOW","proto":"tcp","port":"8000-8100","source":"10.0.0.7/24"}`))
	for _, want := range []string{`"8000:8100"`, `"10.0.0.0/24"`, `"in"`, `"rollback_seconds":60`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	invalid(t, "firewall.add_rule", `{"action":"drop","port":"22"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","port":"70000"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","port":"200:100"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","port":"22","proto":"any"}`)
	invalid(t, "firewall.add_rule", `{"action":"deny"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","source":"10.0.0.0/33"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","port":"22","comment":"x\"; rm"}`)
	invalid(t, "firewall.add_rule", `{"action":"allow","port":"22","rollback_seconds":5}`)
	valid(t, "firewall.delete_rule", `{"id":"ufw:3"}`)
	invalid(t, "firewall.delete_rule", `{"id":"3; reboot"}`)
	valid(t, "firewall.toggle", `{"enabled":true}`)
}
