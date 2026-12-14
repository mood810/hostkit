package main

import "testing"

func TestGlobalSettingBounds(t *testing.T) {
	cases := []struct {
		key  string
		obj  map[string]any
		fail bool
	}{
		{"ssh", map[string]any{"default_port": 22.0}, false},
		{"ssh", map[string]any{"default_port": 70000.0}, true},
		{"alert_policies", map[string]any{"max_escalation_level": 0.0}, true},
		{"monitoring_defaults", map[string]any{"cpu_alert_percent": 101.0}, true},
		{"audit", map[string]any{"retention_days": 10.0}, true},
		{"audit", map[string]any{"retention_days": 365.0}, false},
	}
	for _, c := range cases {
		if got := validateGlobalSetting(c.key, c.obj) != ""; got != c.fail {
			t.Errorf("%s %v: fail=%v want %v", c.key, c.obj, got, c.fail)
		}
	}
}
