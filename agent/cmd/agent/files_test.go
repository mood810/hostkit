package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newTestHost builds a fake host filesystem under a temp dir with /srv as the
// only allowed file root and returns a Config pointing at it.
func newTestHost(t *testing.T) (Config, string) {
	t.Helper()
	host := t.TempDir()
	for _, d := range []string{"srv/app", "etc/ssh", "outside"} {
		if err := os.MkdirAll(filepath.Join(host, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(host, "srv/app/hello.txt"), "hello world\n")
	mustWrite(t, filepath.Join(host, "srv/app/.hidden"), "h")
	mustWrite(t, filepath.Join(host, "outside/secret.txt"), "top secret")
	t.Setenv("FILE_ROOTS", "/srv,/etc")
	return Config{HostRoot: host}, host
}

func mustWrite(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, h handler, cfg Config, params any) (map[string]any, error) {
	t.Helper()
	b, _ := json.Marshal(params)
	res, err := h(context.Background(), cfg, b, func(int, string) {})
	if err != nil {
		return nil, err
	}
	out, _ := json.Marshal(res.Result)
	m := map[string]any{}
	_ = json.Unmarshal(out, &m)
	return m, nil
}

func mustRun(t *testing.T, h handler, cfg Config, params any) map[string]any {
	t.Helper()
	m, err := run(t, h, cfg, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return m
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func TestFileHandlersRegistered(t *testing.T) {
	for _, k := range []string{"file.list", "file.stat", "file.read", "file.write", "file.mkdir", "file.rename", "file.delete", "file.chmod", "file.chown", "file.copy"} {
		if handlers[k] == nil {
			t.Errorf("%s not registered", k)
		}
	}
}

func TestFileRootsParsing(t *testing.T) {
	t.Setenv("FILE_ROOTS", "/srv, /var/www:relative,/a/../b")
	got := fileRoots()
	if len(got) != 2 || got[0] != "/srv" || got[1] != "/var/www" {
		t.Fatalf("fileRoots()=%v", got)
	}
	t.Setenv("FILE_ROOTS", "")
	if len(fileRoots()) != len(defaultFileRoots) {
		t.Fatal("defaults not applied")
	}
}

func TestSensitivePaths(t *testing.T) {
	blocked := []string{"/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/x", "/root/.ssh/authorized_keys", "/home/u/.ssh/id_ed25519",
		"/etc/ssh/ssh_host_rsa_key", "/proc/1/environ", "/sys/kernel", "/dev/sda", "/srv/tls/site.key", "/etc/edgicode-agent/agent.env"}
	for _, p := range blocked {
		if !sensitive(p) {
			t.Errorf("%s should be blocked", p)
		}
	}
	for _, p := range []string{"/etc/passwd", "/home/u/.ssh/id_ed25519.pub", "/etc/ssh/ssh_host_rsa_key.pub", "/srv/app/index.html"} {
		if sensitive(p) {
			t.Errorf("%s should be allowed", p)
		}
	}
}

func TestListConfinedAndHidden(t *testing.T) {
	cfg, _ := newTestHost(t)
	m := mustRun(t, runFileList, cfg, map[string]any{"path": "/srv/app"})
	entries := m["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["name"] != "hello.txt" {
		t.Fatalf("entries=%v", entries)
	}
	if m["hidden_count"].(float64) != 1 || m["parent"] != "/srv" {
		t.Fatalf("hidden_count/parent wrong: %v", m)
	}
	m = mustRun(t, runFileList, cfg, map[string]any{"path": "/srv/app", "show_hidden": true})
	if len(m["entries"].([]any)) != 2 {
		t.Fatal("show_hidden did not include dotfiles")
	}
	if m := mustRun(t, runFileList, cfg, map[string]any{"path": "/srv"}); m["parent"] != "/" {
		t.Fatalf("parent of /srv must be /, got %v", m["parent"])
	}
	for _, p := range []string{"/outside", "/outside/secret.txt", "/srv/../outside", "relative"} {
		if _, err := run(t, runFileList, cfg, map[string]any{"path": p}); err == nil {
			t.Errorf("list %s should fail", p)
		}
	}
	if _, err := run(t, runFileList, cfg, map[string]any{"path": "/srv/app/hello.txt"}); err == nil {
		t.Error("listing a file should fail")
	}
}

func TestSymlinkEscapeBlocked(t *testing.T) {
	cfg, host := newTestHost(t)
	if err := os.Symlink(filepath.Join(host, "outside"), filepath.Join(host, "srv/escape")); err != nil {
		t.Skip("symlinks unsupported")
	}
	if _, err := run(t, runFileList, cfg, map[string]any{"path": "/srv/escape"}); err == nil {
		t.Fatal("symlink escape must be blocked for list")
	}
	if _, err := run(t, runFileRead, cfg, map[string]any{"path": "/srv/escape/secret.txt"}); err == nil {
		t.Fatal("symlink escape must be blocked for read")
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": "/srv/escape/new.txt", "content_base64": b64("x")}); err == nil {
		t.Fatal("symlink escape must be blocked for write")
	}
	// Deleting the symlink itself removes the link, never the target.
	mustRun(t, runFileDelete, cfg, map[string]any{"path": "/srv/escape"})
	if _, err := os.Stat(filepath.Join(host, "outside/secret.txt")); err != nil {
		t.Fatal("deleting a symlink touched its target")
	}
}

func TestSensitiveBlockedInsideRoot(t *testing.T) {
	cfg, host := newTestHost(t)
	mustWrite(t, filepath.Join(host, "etc/shadow"), "root:x")
	mustWrite(t, filepath.Join(host, "etc/ssh/ssh_host_ed25519_key"), "k")
	for _, p := range []string{"/etc/shadow", "/etc/ssh/ssh_host_ed25519_key"} {
		if _, err := run(t, runFileRead, cfg, map[string]any{"path": p}); err == nil || !strings.Contains(err.Error(), "credentials") {
			t.Errorf("read %s: want credentials error, got %v", p, err)
		}
	}
	m := mustRun(t, runFileList, cfg, map[string]any{"path": "/etc", "show_hidden": true})
	for _, e := range m["entries"].([]any) {
		if e.(map[string]any)["name"] == "shadow" {
			t.Fatal("sensitive file listed")
		}
	}
}

func TestStatAndRead(t *testing.T) {
	cfg, _ := newTestHost(t)
	m := mustRun(t, runFileStat, cfg, map[string]any{"path": "/srv/app/hello.txt"})
	if m["sha256"] != sha("hello world\n") {
		t.Fatalf("sha256=%v", m["sha256"])
	}
	e := m["entry"].(map[string]any)
	if e["type"] != "file" || e["size"].(float64) != 12 || e["mode"] != "0644" {
		t.Fatalf("entry=%v", e)
	}
	r := mustRun(t, runFileRead, cfg, map[string]any{"path": "/srv/app/hello.txt"})
	if r["content"] != "hello world\n" || r["encoding"] != "utf-8" || r["eof"] != true {
		t.Fatalf("read=%v", r)
	}
	r = mustRun(t, runFileRead, cfg, map[string]any{"path": "/srv/app/hello.txt", "offset": 6, "length": 5})
	if r["content"] != "world" || r["eof"] != false {
		t.Fatalf("partial read=%v", r)
	}
	if _, err := run(t, runFileRead, cfg, map[string]any{"path": "/srv/app/hello.txt", "length": fileMaxRead + 1}); err == nil {
		t.Fatal("oversized read accepted")
	}
}

func TestReadBinaryIsBase64(t *testing.T) {
	cfg, host := newTestHost(t)
	if err := os.WriteFile(filepath.Join(host, "srv/app/bin"), []byte{0, 1, 2, 255}, 0o644); err != nil {
		t.Fatal(err)
	}
	r := mustRun(t, runFileRead, cfg, map[string]any{"path": "/srv/app/bin"})
	if r["encoding"] != "base64" || r["content"] != base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 255}) {
		t.Fatalf("read=%v", r)
	}
}

func TestWriteAtomicWithConcurrency(t *testing.T) {
	cfg, host := newTestHost(t)
	p := "/srv/app/hello.txt"
	// Stale digest is rejected.
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": p, "content_base64": b64("new"), "if_match_sha256": sha("other")}); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("want conflict, got %v", err)
	}
	mustRun(t, runFileWrite, cfg, map[string]any{"path": p, "content_base64": b64("new"), "if_match_sha256": sha("hello world\n")})
	b, _ := os.ReadFile(filepath.Join(host, "srv/app/hello.txt"))
	if string(b) != "new" {
		t.Fatalf("content=%q", b)
	}
	fi, _ := os.Stat(filepath.Join(host, "srv/app/hello.txt"))
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode not preserved: %v", fi.Mode())
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(filepath.Join(host, "srv/app"))
	for _, e := range ents {
		if e.Name() != "hello.txt" && e.Name() != ".hidden" {
			t.Fatalf("leftover file %s", e.Name())
		}
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": p, "content_base64": b64("x"), "create_only": true}); err == nil {
		t.Fatal("create_only overwrote existing file")
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": "/srv/app/big", "content_base64": b64(strings.Repeat("a", fileMaxWrite+1))}); err == nil {
		t.Fatal("oversized write accepted")
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": "/srv/app/gone", "content_base64": b64("x"), "if_match_sha256": sha("x")}); err == nil {
		t.Fatal("if_match on missing file accepted")
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": "/srv", "content_base64": b64("x")}); err == nil {
		t.Fatal("writing a root accepted")
	}
}

func TestMkdirRenameCopyDelete(t *testing.T) {
	cfg, host := newTestHost(t)
	if _, err := run(t, runFileMkdir, cfg, map[string]any{"path": "/srv/a/b/c"}); err == nil {
		t.Fatal("mkdir without parents should fail for missing parent")
	}
	mustRun(t, runFileMkdir, cfg, map[string]any{"path": "/srv/a/b/c", "parents": true})
	if fi, err := os.Stat(filepath.Join(host, "srv/a/b/c")); err != nil || !fi.IsDir() {
		t.Fatal("mkdir -p failed")
	}
	mustRun(t, runFileRename, cfg, map[string]any{"from": "/srv/app/hello.txt", "to": "/srv/a/moved.txt"})
	if _, err := os.Stat(filepath.Join(host, "srv/a/moved.txt")); err != nil {
		t.Fatal("rename failed")
	}
	if _, err := run(t, runFileRename, cfg, map[string]any{"from": "/srv/a", "to": "/srv/a/b/inside"}); err == nil {
		t.Fatal("moving a dir into itself accepted")
	}
	if _, err := run(t, runFileRename, cfg, map[string]any{"from": "/srv/a/moved.txt", "to": "/outside/x"}); err == nil {
		t.Fatal("rename outside roots accepted")
	}
	mustRun(t, runFileCopy, cfg, map[string]any{"from": "/srv/a", "to": "/srv/a-copy"})
	if b, err := os.ReadFile(filepath.Join(host, "srv/a-copy/moved.txt")); err != nil || string(b) != "hello world\n" {
		t.Fatal("tree copy failed")
	}
	if _, err := run(t, runFileCopy, cfg, map[string]any{"from": "/srv/a", "to": "/srv/a-copy"}); err == nil {
		t.Fatal("copy over existing without overwrite accepted")
	}
	if _, err := run(t, runFileCopy, cfg, map[string]any{"from": "/srv/a", "to": "/srv/a/b/self"}); err == nil {
		t.Fatal("copy into itself accepted")
	}
	if _, err := run(t, runFileDelete, cfg, map[string]any{"path": "/srv/a"}); err == nil {
		t.Fatal("non-recursive delete of non-empty dir accepted")
	}
	mustRun(t, runFileDelete, cfg, map[string]any{"path": "/srv/a", "recursive": true})
	if _, err := os.Stat(filepath.Join(host, "srv/a")); !os.IsNotExist(err) {
		t.Fatal("recursive delete failed")
	}
	if _, err := run(t, runFileDelete, cfg, map[string]any{"path": "/srv"}); err == nil {
		t.Fatal("deleting a root accepted")
	}
}

func TestDeleteRefusesTreeWithCredentials(t *testing.T) {
	cfg, host := newTestHost(t)
	if err := os.MkdirAll(filepath.Join(host, "srv/certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(host, "srv/certs/site.key"), "k")
	if _, err := run(t, runFileDelete, cfg, map[string]any{"path": "/srv/certs", "recursive": true}); err == nil {
		t.Fatal("recursive delete over credential file accepted")
	}
}

func TestChmod(t *testing.T) {
	cfg, host := newTestHost(t)
	mustRun(t, runFileChmod, cfg, map[string]any{"path": "/srv/app/hello.txt", "mode": "600"})
	fi, _ := os.Stat(filepath.Join(host, "srv/app/hello.txt"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v", fi.Mode())
	}
	for _, bad := range []string{"9", "abc", "17777"} {
		if _, err := run(t, runFileChmod, cfg, map[string]any{"path": "/srv/app/hello.txt", "mode": bad}); err == nil {
			t.Errorf("mode %q accepted", bad)
		}
	}
}

func TestChownValidation(t *testing.T) {
	cfg, _ := newTestHost(t)
	if _, err := run(t, runFileChown, cfg, map[string]any{"path": "/srv/app/hello.txt"}); err == nil {
		t.Fatal("chown without owner/group accepted")
	}
	if _, err := run(t, runFileChown, cfg, map[string]any{"path": "/srv/app/hello.txt", "owner": "no-such-user-xyz"}); err == nil {
		t.Fatal("unknown user accepted")
	}
}

func TestParseIDFile(t *testing.T) {
	byID, byName := parseIDFile(strings.NewReader("root:x:0:0::/root:/bin/sh\n#c:x:9\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nbad\n"))
	if byID[33] != "www-data" || byName["root"] != 0 || len(byName) != 2 {
		t.Fatalf("byID=%v byName=%v", byID, byName)
	}
	if id, err := lookupID("33", byName); err != nil || id != 33 {
		t.Fatal("numeric lookup failed")
	}
	if id, _ := lookupID("", byName); id != -1 {
		t.Fatal("empty lookup must be -1")
	}
}

func TestListFilesystemRootBrowseOnly(t *testing.T) {
	cfg, host := newTestHost(t)
	os.MkdirAll(filepath.Join(host, "var/www/html"), 0o755)
	os.MkdirAll(filepath.Join(host, "bin"), 0o755)
	t.Setenv("FILE_ROOTS", "/srv,/etc,/var/www")
	m := mustRun(t, runFileList, cfg, map[string]any{"path": "/"})
	if m["path"] != "/" || m["parent"] != "" || m["browse_only"] != true || m["writable"] != false {
		t.Fatalf("root listing metadata wrong: %v", m)
	}
	access := map[string]string{}
	for _, e := range m["entries"].([]any) {
		em := e.(map[string]any)
		access[em["name"].(string)] = em["access"].(string)
	}
	// Real directories are listed, not just a mapped website folder.
	for name, want := range map[string]string{"srv": "allowed", "etc": "allowed", "var": "browse", "bin": "denied", "outside": "denied"} {
		if access[name] != want {
			t.Errorf("%s access=%q want %q (all=%v)", name, access[name], want, access)
		}
	}
	if _, ok := access["html"]; ok {
		t.Fatal("/ must not be mapped to /var/www")
	}
	m = mustRun(t, runFileList, cfg, map[string]any{"path": "/var"})
	if m["parent"] != "/" || len(m["entries"].([]any)) != 1 {
		t.Fatalf("/var listing wrong: %v", m)
	}
	if _, err := run(t, runFileList, cfg, map[string]any{"path": "/bin"}); err == nil {
		t.Fatal("/bin is outside FILE_ROOTS and must be refused")
	}
	if _, err := run(t, runFileMkdir, cfg, map[string]any{"path": "/var/x"}); err == nil {
		t.Fatal("writes in a browse-only ancestor must be refused")
	}
}

func TestReadOnlyRootsRefuseWrites(t *testing.T) {
	cfg, host := newTestHost(t)
	mustWrite(t, filepath.Join(host, "etc/app.conf"), "a=1")
	t.Setenv("FILE_READONLY_ROOTS", "/etc")
	if m := mustRun(t, runFileList, cfg, map[string]any{"path": "/etc"}); m["writable"] != false {
		t.Fatal("/etc must report writable=false")
	}
	if _, err := run(t, runFileWrite, cfg, map[string]any{"path": "/etc/app.conf", "content_base64": "eA=="}); err == nil {
		t.Fatal("write in read-only root must fail")
	}
	if _, err := run(t, runFileDelete, cfg, map[string]any{"path": "/etc/app.conf"}); err == nil {
		t.Fatal("delete in read-only root must fail")
	}
	mustRun(t, runFileRead, cfg, map[string]any{"path": "/etc/app.conf"})
	if m := mustRun(t, runFileList, cfg, map[string]any{"path": "/srv"}); m["writable"] != true {
		t.Fatal("/srv must be writable")
	}
}
