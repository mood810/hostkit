package identity

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSaveLoadAndResolve(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "sub", "identity.json")
	want := Credentials{
		ServerID:   "11111111-2222-4333-8444-555555555555",
		AgentToken: "secret-agent-token-xyz",
		APIURL:     "https://dhibix-api.edgicode.com/",
		EnrolledAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := Save(idPath, want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(idPath)
		if err != nil {
			t.Fatalf("Stat failed: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 mode, got %o", info.Mode().Perm())
		}
	}

	got, err := Load(idPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got.ServerID != want.ServerID || got.AgentToken != want.AgentToken || got.APIURL != "https://dhibix-api.edgicode.com" {
		t.Fatalf("loaded mismatch: %+v", got)
	}

	// Credentials.String must redact token.
	if strings.Contains(got.String(), want.AgentToken) {
		t.Fatalf("Credentials.String leaked token: %s", got.String())
	}

	// File takes precedence over env fallback.
	resolved, err := Resolve(idPath, "env-server", "env-token", "https://fallback.example.com")
	if err != nil || resolved.ServerID != want.ServerID || resolved.AgentToken != want.AgentToken {
		t.Fatalf("Resolve did not prefer identity file: got=%+v err=%v", resolved, err)
	}

	// Env fallback works when file is absent.
	missingPath := filepath.Join(dir, "absent", "identity.json")
	fallback, err := Resolve(missingPath, "env-server", "env-token", "https://dhibix-api.edgicode.com")
	if err != nil || fallback.ServerID != "env-server" || fallback.AgentToken != "env-token" {
		t.Fatalf("Resolve env fallback failed: got=%+v err=%v", fallback, err)
	}
}

func TestRejectsSymlinkAndLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions and symlinks test")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	if err := Save(target, Credentials{ServerID: "srv-1", AgentToken: "tok-1"}); err != nil {
		t.Fatalf("Save target: %v", err)
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := Load(link); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on Load, got %v", err)
	}
	if err := Save(link, Credentials{ServerID: "srv-1", AgentToken: "tok-1"}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on Save, got %v", err)
	}

	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := Load(target); !errors.Is(err, ErrLoosePermissions) {
		t.Fatalf("expected ErrLoosePermissions, got %v", err)
	}
}
