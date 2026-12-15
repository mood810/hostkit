package config

import (
	"os"
	"path/filepath"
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

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("HOSTKIT_DOTENV_TEST=loaded-value\nHOSTKIT_DOTENV_PRESET=from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}

	original, hadOriginal := os.LookupEnv("HOSTKIT_DOTENV_TEST")
	if err := os.Unsetenv("HOSTKIT_DOTENV_TEST"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadOriginal {
			_ = os.Setenv("HOSTKIT_DOTENV_TEST", original)
		} else {
			_ = os.Unsetenv("HOSTKIT_DOTENV_TEST")
		}
	})
	t.Setenv("HOSTKIT_DOTENV_PRESET", "from-process")
	loaded, found, err := loadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	if !found || loaded != 1 {
		t.Fatalf("found=%v loaded=%d, want found=true loaded=1", found, loaded)
	}
	if got := os.Getenv("HOSTKIT_DOTENV_TEST"); got != "loaded-value" {
		t.Fatalf("loaded variable = %q, want %q", got, "loaded-value")
	}
	if got := os.Getenv("HOSTKIT_DOTENV_PRESET"); got != "from-process" {
		t.Fatalf("process variable was overridden: %q", got)
	}
}

func TestLoadDotEnvMissing(t *testing.T) {
	loaded, found, err := loadDotEnv(filepath.Join(t.TempDir(), ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if found || loaded != 0 {
		t.Fatalf("found=%v loaded=%d, want found=false loaded=0", found, loaded)
	}
}
