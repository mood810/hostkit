package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChunkedUpload(t *testing.T) {
	cfg, host := newTestHost(t)
	a, b := "first-chunk|", "second-chunk"
	id := "upload-0001"
	mustRun(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/up.txt", "upload_id": id, "offset": 0, "content_base64": b64(a)})
	// A duplicate delivery of the same chunk is accepted idempotently.
	mustRun(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/up.txt", "upload_id": id, "offset": 0, "content_base64": b64(a)})
	if _, err := run(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/up.txt", "upload_id": id, "offset": 3, "content_base64": b64(b)}); err == nil {
		t.Fatal("out-of-order chunk accepted")
	}
	res := mustRun(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/up.txt", "upload_id": id, "offset": len(a), "content_base64": b64(b),
		"final": true, "total_size": len(a + b), "sha256": sha(a + b)})
	if res["sha256"] != sha(a+b) || res["created"] != true {
		t.Fatalf("unexpected result %v", res)
	}
	if got, _ := os.ReadFile(filepath.Join(host, "srv/app/up.txt")); string(got) != a+b {
		t.Fatalf("content = %q", got)
	}
	ents, _ := os.ReadDir(filepath.Join(host, "srv/app"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), uploadStagingPrefix) {
			t.Fatal("staging file left behind")
		}
	}
}

func TestUploadRefusesExistingAndBadHash(t *testing.T) {
	cfg, host := newTestHost(t)
	if _, err := run(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/hello.txt", "upload_id": "upload-0002", "offset": 0,
		"content_base64": b64("x"), "final": true, "total_size": 1}); err == nil {
		t.Fatal("overwrote existing file without overwrite flag")
	}
	if _, err := run(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/new.txt", "upload_id": "upload-0003", "offset": 0,
		"content_base64": b64("x"), "final": true, "total_size": 1, "sha256": sha("y")}); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	if _, err := os.Stat(filepath.Join(host, "srv/app/new.txt")); err == nil {
		t.Fatal("corrupted upload installed")
	}
	if _, err := run(t, runFileUpload, cfg, map[string]any{"path": "/outside/x", "upload_id": "upload-0004", "offset": 0, "content_base64": b64("x")}); err == nil {
		t.Fatal("upload outside roots accepted")
	}
	// Conflict detection: if_match must match the current content.
	if _, err := run(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/hello.txt", "upload_id": "upload-0005", "offset": 0,
		"content_base64": b64("new"), "final": true, "total_size": 3, "if_match_sha256": sha("stale")}); err == nil {
		t.Fatal("stale if_match accepted")
	}
	mustRun(t, runFileUpload, cfg, map[string]any{"path": "/srv/app/hello.txt", "upload_id": "upload-0006", "offset": 0,
		"content_base64": b64("new"), "final": true, "total_size": 3, "if_match_sha256": sha("hello world\n")})
}

func TestDirSize(t *testing.T) {
	cfg, host := newTestHost(t)
	os.MkdirAll(filepath.Join(host, "srv/app/sub"), 0o755)
	mustWrite(t, filepath.Join(host, "srv/app/sub/a"), "12345")
	res := mustRun(t, runFileDirSize, cfg, map[string]any{"path": "/srv/app"})
	// hello.txt (12) + .hidden (1) + sub/a (5)
	if res["size"].(float64) != 18 || res["files"].(float64) != 3 || res["dirs"].(float64) != 1 {
		t.Fatalf("unexpected %v", res)
	}
	if _, err := run(t, runFileDirSize, cfg, map[string]any{"path": "/outside"}); err == nil {
		t.Fatal("dirsize outside roots accepted")
	}
}

func TestArchiveAndExtractRoundTrip(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			cfg, host := newTestHost(t)
			os.MkdirAll(filepath.Join(host, "srv/app/sub"), 0o755)
			mustWrite(t, filepath.Join(host, "srv/app/sub/b.txt"), "bee")
			dest := "/srv/out." + format
			res := mustRun(t, runFileArchive, cfg, map[string]any{"sources": []string{"/srv/app"}, "dest": dest, "format": format})
			if res["files"].(float64) < 3 {
				t.Fatalf("archived %v", res)
			}
			if _, err := run(t, runFileArchive, cfg, map[string]any{"sources": []string{"/srv/app"}, "dest": dest, "format": format}); err == nil {
				t.Fatal("overwrote archive without overwrite")
			}
			mustRun(t, runFileExtract, cfg, map[string]any{"path": dest, "dest": "/srv/x"})
			if got, _ := os.ReadFile(filepath.Join(host, "srv/x/app/sub/b.txt")); string(got) != "bee" {
				t.Fatalf("extracted %q", got)
			}
		})
	}
}

func TestArchiveRejectsDestInsideSource(t *testing.T) {
	cfg, _ := newTestHost(t)
	if _, err := run(t, runFileArchive, cfg, map[string]any{"sources": []string{"/srv/app"}, "dest": "/srv/app/self.zip", "format": "zip"}); err == nil {
		t.Fatal("archive inside its source accepted")
	}
	if _, err := run(t, runFileArchive, cfg, map[string]any{"sources": []string{"/outside"}, "dest": "/srv/o.zip", "format": "zip"}); err == nil {
		t.Fatal("archived a path outside the roots")
	}
}

func TestExtractBlocksZipSlip(t *testing.T) {
	cfg, host := newTestHost(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../../outside/pwned.txt")
	w.Write([]byte("x"))
	zw.Close()
	if err := os.WriteFile(filepath.Join(host, "srv/evil.zip"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, runFileExtract, cfg, map[string]any{"path": "/srv/evil.zip", "dest": "/srv/x"})
	if _, err := os.Stat(filepath.Join(host, "outside/pwned.txt")); err == nil {
		t.Fatal("zip-slip entry escaped the destination")
	}
}

func TestListPagination(t *testing.T) {
	cfg, host := newTestHost(t)
	for i := 0; i < fileMaxList+5; i++ {
		mustWrite(t, filepath.Join(host, "srv/app", "f"+strings.Repeat("0", 4-len(itoa(i)))+itoa(i)), "")
	}
	first := mustRun(t, runFileList, cfg, map[string]any{"path": "/srv/app"})
	if first["truncated"] != true || len(first["entries"].([]any)) != fileMaxList {
		t.Fatalf("first page: truncated=%v n=%d", first["truncated"], len(first["entries"].([]any)))
	}
	second := mustRun(t, runFileList, cfg, map[string]any{"path": "/srv/app", "offset": fileMaxList})
	if second["truncated"] != false || len(second["entries"].([]any)) != 6 { // 5 extra + hello.txt
		t.Fatalf("second page: %v entries", len(second["entries"].([]any)))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}
