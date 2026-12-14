package operations

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.10.0", "0.9.0", 1},
		{"v0.5.2", "0.5.2", 0},
		{"agent-v0.5.1", "v0.5.2", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"dev", "0.0.1", -1},
		{"0.5.0", "", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestValidateAgentUpdate(t *testing.T) {
	good := `{"version":"v0.5.2","asset":"hostkit-agent-linux-amd64","sha256":"` + strings.Repeat("a", 64) + `"}`
	if _, err := validateAgentUpdate(json.RawMessage(good)); err != nil {
		t.Fatalf("valid params rejected: %v", err)
	}
	bad := []string{
		`{"version":"latest","asset":"hostkit-agent-linux-amd64","sha256":"` + strings.Repeat("a", 64) + `"}`,
		`{"version":"v0.5.2","asset":"/bin/sh","sha256":"` + strings.Repeat("a", 64) + `"}`,
		`{"version":"v0.5.2","asset":"hostkit-agent-linux-amd64","sha256":"abc"}`,
		`{"version":"v0.5.2","asset":"hostkit-agent-linux-amd64","sha256":"` + strings.Repeat("a", 64) + `","url":"http://evil"}`,
	}
	for _, b := range bad {
		if _, err := validateAgentUpdate(json.RawMessage(b)); err == nil {
			t.Errorf("accepted invalid params %s", b)
		}
	}
}
