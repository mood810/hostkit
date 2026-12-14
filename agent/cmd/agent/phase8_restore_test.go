package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreHandlersRegistered(t *testing.T) {
	for _, op := range []string{"restore.preflight", "restore.run", "restore.test"} {
		if handlers[op] == nil {
			t.Errorf("%s not registered", op)
		}
	}
}

func TestRestoreValidPathsRejectsTraversal(t *testing.T) {
	if err := rsValidPaths("/restore/a/../../etc", nil); err == nil {
		t.Error("traversal in target must be rejected")
	}
	if err := rsValidPaths("/restore/x", []string{"relative/path"}); err == nil {
		t.Error("relative path must be rejected")
	}
	if err := rsValidPaths("/restore/2026-01-01", []string{"/etc/nginx"}); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreArgs(t *testing.T) {
	a := strings.Join(restoreArgs("abcdef12", "/restore/x", []string{"/etc"}, false), " ")
	if a != "restore abcdef12 --target /restore/x --json --include /etc --overwrite never" {
		t.Fatalf("got %q", a)
	}
	if strings.Contains(strings.Join(restoreArgs("abcdef12", "/", nil, true), " "), "never") {
		t.Error("overwrite=true must not pass --overwrite never")
	}
}

func TestParseRestoreOutputPrefersSummary(t *testing.T) {
	out := `{"message_type":"status","percent_done":0.4,"files_restored":2}
{"message_type":"summary","files_restored":10,"bytes_restored":500}
{"message_type":"status","percent_done":1,"files_restored":3}`
	s, ok := parseRestoreOutput([]byte(out))
	if !ok || s.MessageType != "summary" || s.FilesRestored != 10 || s.BytesRestored != 500 {
		t.Fatalf("got %+v", s)
	}
}

func TestVerifyTreeCountsFiles(t *testing.T) {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "a"), []byte("hello"), 0o600)
	_ = os.MkdirAll(filepath.Join(d, "sub"), 0o700)
	_ = os.WriteFile(filepath.Join(d, "sub", "b"), []byte("world!"), 0o600)
	v := verifyTree(d)
	if v.Files != 2 || v.Bytes != 11 || v.Checksum == "" || len(v.Errors) != 0 {
		t.Fatalf("got %+v", v)
	}
}

func TestPreflightReportsInsufficientSpace(t *testing.T) {
	d := t.TempDir()
	rep := preflight(rsPreflightParams{Mode: "alternate", TargetPath: d, SizeBytes: 1 << 62})
	if rep.OK {
		t.Fatal("expected failure for impossible size")
	}
	rep = preflight(rsPreflightParams{Mode: "alternate", TargetPath: d, SizeBytes: 1})
	if !rep.OK || !rep.Writable {
		t.Fatalf("expected ok, got %+v", rep)
	}
}
