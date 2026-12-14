package config

import (
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaults(t *testing.T) {
	m, err := FromEnv(env(nil))
	if err != nil || m.OnlineWindow != 90*time.Second || m.OfflineAfter != 5*time.Minute {
		t.Fatalf("defaults wrong: %+v %v", m, err)
	}
}

func TestOverrides(t *testing.T) {
	m, err := FromEnv(env(map[string]string{"STATUS_ONLINE_WINDOW": "60s", "STATUS_OFFLINE_AFTER": "10m", "METRICS_RAW_RETENTION": "14d", "METRICS_ROLLUP_RETENTION": "365d"}))
	if err != nil {
		t.Fatal(err)
	}
	if m.OnlineWindow != time.Minute || m.OfflineAfter != 10*time.Minute || m.RawRetention != 14*24*time.Hour || m.RollupRetention != 365*24*time.Hour {
		t.Fatalf("overrides wrong: %+v", m)
	}
}

func TestInvalid(t *testing.T) {
	for _, e := range []map[string]string{
		{"STATUS_ONLINE_WINDOW": "abc"},
		{"STATUS_ONLINE_WINDOW": "10m", "STATUS_OFFLINE_AFTER": "5m"},
		{"METRICS_RAW_RETENTION": "1h"},
		{"METRICS_RAW_RETENTION": "30d", "METRICS_ROLLUP_RETENTION": "7d"},
	} {
		if _, err := FromEnv(env(e)); err == nil {
			t.Errorf("expected error for %v", e)
		}
	}
}
