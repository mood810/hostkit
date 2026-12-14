package operations

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAdminTypesRegistered(t *testing.T) {
	destructive := map[string]bool{"process.signal": true, "service.action": true, "docker.action": true, "docker.image_remove": true}
	for _, typ := range []string{"process.list", "process.signal", "service.list", "service.status", "service.config", "service.logs", "service.action",
		"docker.info", "docker.containers", "docker.inspect", "docker.stats", "docker.logs", "docker.images", "docker.volumes", "docker.networks",
		"docker.events", "docker.action", "docker.image_pull", "docker.image_remove", "log.sources", "log.query", "net.info", "net.check"} {
		d, ok := Lookup(typ)
		if !ok {
			t.Fatalf("%s not registered", typ)
		}
		if d.Destructive != destructive[typ] {
			t.Errorf("%s destructive=%v", typ, d.Destructive)
		}
		if d.Privileged {
			t.Errorf("%s must not need the privileged helper", typ)
		}
	}
}

func valid(t *testing.T, typ, params string) json.RawMessage {
	t.Helper()
	r, _, err := Validate(typ, json.RawMessage(params), 0)
	if err != nil {
		t.Fatalf("%s %s: %v", typ, params, err)
	}
	return r.Params
}

func invalid(t *testing.T, typ, params string) {
	t.Helper()
	if _, _, err := Validate(typ, json.RawMessage(params), 0); err == nil {
		t.Errorf("%s %s: expected error", typ, params)
	}
}

func TestProcessSignalValidation(t *testing.T) {
	if got := string(valid(t, "process.signal", `{"pid":42,"signal":"sigkill"}`)); !strings.Contains(got, `"KILL"`) {
		t.Errorf("signal not normalised: %s", got)
	}
	if got := string(valid(t, "process.signal", `{"pid":42}`)); !strings.Contains(got, `"TERM"`) {
		t.Errorf("default signal: %s", got)
	}
	invalid(t, "process.signal", `{"pid":1,"signal":"TERM"}`)
	invalid(t, "process.signal", `{"pid":0}`)
	invalid(t, "process.signal", `{"pid":42,"signal":"STOP"}`)
	invalid(t, "process.signal", `{"pid":42,"cmd":"rm"}`)
}

func TestUnitValidation(t *testing.T) {
	for in, want := range map[string]string{"nginx": "nginx.service", "postfix@-.service": "postfix@-.service", "getty@tty1": "getty@tty1.service", "docker.socket": "docker.socket"} {
		got, err := CleanUnit(in)
		if err != nil || got != want {
			t.Errorf("CleanUnit(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "-x", "nginx;reboot", "a b", "../etc", "foo.bar", "$(id)"} {
		if _, err := CleanUnit(bad); err == nil {
			t.Errorf("CleanUnit(%q) accepted", bad)
		}
	}
	invalid(t, "service.action", `{"unit":"nginx","action":"mask"}`)
	valid(t, "service.action", `{"unit":"nginx","action":"reload"}`)
	invalid(t, "service.logs", `{"unit":"nginx","lines":5000}`)
}

func TestDockerValidation(t *testing.T) {
	valid(t, "docker.action", `{"id":"web_1","action":"pause"}`)
	invalid(t, "docker.action", `{"id":"web_1","action":"exec"}`)
	invalid(t, "docker.inspect", `{"id":"../../x"}`)
	valid(t, "docker.image_pull", `{"image":"nginx:1.27-alpine"}`)
	valid(t, "docker.image_pull", `{"image":"ghcr.io/org/app@sha256:abc"}`)
	invalid(t, "docker.image_pull", `{"image":"nginx; rm -rf /"}`)
	valid(t, "docker.containers", ``)
	invalid(t, "docker.events", `{"since_minutes":99999}`)
}

func TestLogQueryValidation(t *testing.T) {
	valid(t, "log.query", `{"source":"journal","unit":"nginx","priority":"err"}`)
	valid(t, "log.query", `{"source":"file","path":"/var/log/nginx/syslog"}`)
	invalid(t, "log.query", `{"source":"file","path":"/var/log/../../etc/shadow"}`)
	invalid(t, "log.query", `{"source":"file","path":"/etc/passwd"}`)
	invalid(t, "log.query", `{"source":"file","path":"/var/logs/x"}`)
	invalid(t, "log.query", `{"source":"journal","priority":"loud"}`)
	invalid(t, "log.query", `{"source":"shell"}`)
}

func TestNetCheckValidation(t *testing.T) {
	valid(t, "net.check", `{"host":"example.com","port":443}`)
	valid(t, "net.check", `{"host":"2001:db8::1"}`)
	invalid(t, "net.check", `{"host":"a b"}`)
	invalid(t, "net.check", `{"host":"example.com","port":70000}`)
}
