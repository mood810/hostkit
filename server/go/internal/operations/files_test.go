package operations

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestFileTypesRegistered(t *testing.T) {
	for _, typ := range []string{"file.list", "file.stat", "file.read", "file.write", "file.mkdir", "file.rename", "file.delete", "file.chmod", "file.chown", "file.copy"} {
		if _, ok := Lookup(typ); !ok {
			t.Errorf("%s not registered", typ)
		}
	}
	if d, _ := Lookup("file.delete"); !d.Destructive {
		t.Error("file.delete must be destructive")
	}
	if d, _ := Lookup("file.write"); d.Destructive {
		t.Error("file.write should not require confirmation")
	}
}

func TestCleanFilePath(t *testing.T) {
	good := map[string]string{"/var/www": "/var/www", "/var//www/": "/var/www", "/srv/./a": "/srv/a", "/": "/"}
	for in, want := range good {
		got, err := CleanFilePath(in)
		if err != nil || got != want {
			t.Errorf("CleanFilePath(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	bad := []string{"", "relative/path", "/var/../etc/shadow", "/a\x00b", "/a\nb", "/" + strings.Repeat("a", 256), "/" + strings.Repeat("a/", 2100)}
	for _, in := range bad {
		if _, err := CleanFilePath(in); err == nil {
			t.Errorf("CleanFilePath(%q) accepted", in)
		}
	}
}

func validate(t *testing.T, typ, params string) error {
	t.Helper()
	_, _, err := Validate(typ, json.RawMessage(params), 0)
	return err
}

func TestFileParamValidation(t *testing.T) {
	ok := []struct{ typ, p string }{
		{"file.list", `{"path":"/var/www"}`},
		{"file.stat", `{"path":"/"}`},
		{"file.read", `{"path":"/etc/hosts","length":1024}`},
		{"file.write", `{"path":"/srv/a.txt","content_base64":"aGk="}`},
		{"file.mkdir", `{"path":"/srv/new","parents":true}`},
		{"file.rename", `{"from":"/srv/a","to":"/srv/b"}`},
		{"file.delete", `{"path":"/srv/a","recursive":true}`},
	}
	for _, c := range ok {
		if err := validate(t, c.typ, c.p); err != nil {
			t.Errorf("%s %s rejected: %v", c.typ, c.p, err)
		}
	}
	big := base64.StdEncoding.EncodeToString(make([]byte, MaxFileWrite+1))
	bad := []struct{ typ, p string }{
		{"file.list", `{}`},
		{"file.list", `{"path":"/x","extra":1}`},
		{"file.read", `{"path":"/x","length":70000}`},
		{"file.read", `{"path":"/x","offset":-1}`},
		{"file.write", `{"path":"/","content_base64":""}`},
		{"file.write", `{"path":"/srv/a","content_base64":"!!"}`},
		{"file.write", `{"path":"/srv/a","content_base64":"` + big + `"}`},
		{"file.write", `{"path":"/srv/a","content_base64":"","if_match_sha256":"zz"}`},
		{"file.mkdir", `{"path":"/"}`},
		{"file.rename", `{"from":"/srv/a","to":"/srv/a"}`},
		{"file.rename", `{"from":"/srv/a","to":"/srv/a/b"}`},
		{"file.delete", `{"path":"/"}`},
		{"file.delete", `{"path":"/srv/../etc"}`},
	}
	for _, c := range bad {
		if err := validate(t, c.typ, c.p); err == nil {
			t.Errorf("%s %s accepted", c.typ, c.p)
		}
	}
}

func TestFileReadDefaultLength(t *testing.T) {
	req, _, err := Validate("file.read", json.RawMessage(`{"path":"/etc/hosts"}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	var p FileReadParams
	_ = json.Unmarshal(req.Params, &p)
	if p.Length != DefaultReadSize {
		t.Fatalf("default length %d", p.Length)
	}
}

func TestFileChmodChownCopyValidation(t *testing.T) {
	ok := map[string]string{
		"file.chmod": `{"path":"/srv/a","mode":"755"}`,
		"file.chown": `{"path":"/srv/a","owner":"www-data","group":"33"}`,
		"file.copy":  `{"from":"/srv/a","to":"/srv/b"}`,
	}
	for typ, p := range ok {
		if err := validate(t, typ, p); err != nil {
			t.Errorf("%s %s rejected: %v", typ, p, err)
		}
	}
	bad := map[string][]string{
		"file.chmod": {`{"path":"/srv/a","mode":"999"}`, `{"path":"/srv/a","mode":"u+x"}`, `{"path":"/srv/a","mode":"17777"}`, `{"path":"/","mode":"755"}`},
		"file.chown": {`{"path":"/srv/a"}`, `{"path":"/srv/a","owner":"root;rm"}`, `{"path":"/srv/a","group":"A B"}`},
		"file.copy":  {`{"from":"/srv/a","to":"/srv/a"}`, `{"from":"/srv/a","to":"/srv/a/b"}`, `{"from":"/srv/a","to":"/"}`, `{"from":"/","to":"/x"}`},
	}
	for typ, ps := range bad {
		for _, p := range ps {
			if err := validate(t, typ, p); err == nil {
				t.Errorf("%s %s accepted", typ, p)
			}
		}
	}
}

func TestParseFileModeNormalises(t *testing.T) {
	if v, err := ParseFileMode("0644"); err != nil || v != 0o644 {
		t.Fatalf("got %o %v", v, err)
	}
}

func TestFileUploadArchiveExtractValidation(t *testing.T) {
	chunk := base64.StdEncoding.EncodeToString([]byte("abc"))
	sum := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	ok := []struct{ typ, p string }{
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":0,"content_base64":"` + chunk + `"}`},
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":3,"content_base64":"` + chunk + `","final":true,"total_size":6,"sha256":"` + sum + `"}`},
		{"file.dirsize", `{"path":"/srv"}`},
		{"file.archive", `{"sources":["/srv/a","/srv/b"],"dest":"/srv/out.zip","format":"zip"}`},
		{"file.extract", `{"path":"/srv/out.tar.gz","dest":"/srv/x"}`},
		{"file.list", `{"path":"/srv","offset":250}`},
	}
	for _, c := range ok {
		if err := validate(t, c.typ, c.p); err != nil {
			t.Errorf("%s %s rejected: %v", c.typ, c.p, err)
		}
	}
	bad := []struct{ typ, p string }{
		{"file.upload", `{"path":"/srv/a","upload_id":"x","offset":0,"content_base64":"` + chunk + `"}`},
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":-1,"content_base64":"` + chunk + `"}`},
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":0,"content_base64":"` + chunk + `","final":true,"total_size":99}`},
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":0,"content_base64":"` + chunk + `","overwrite":true}`},
		{"file.upload", `{"path":"/srv/a","upload_id":"abcd-1234","offset":268435455,"content_base64":"` + chunk + `"}`},
		{"file.upload", `{"path":"/","upload_id":"abcd-1234","offset":0,"content_base64":""}`},
		{"file.archive", `{"sources":[],"dest":"/srv/o.zip","format":"zip"}`},
		{"file.archive", `{"sources":["/srv/a"],"dest":"/srv/o.rar","format":"rar"}`},
		{"file.archive", `{"sources":["/srv/a"],"dest":"/srv/a/o.zip","format":"zip"}`},
		{"file.archive", `{"sources":["/srv/a","/srv/a"],"dest":"/srv/o.zip","format":"zip"}`},
		{"file.extract", `{"path":"/srv/o.zip","dest":"/"}`},
		{"file.extract", `{"path":"/srv/../o.zip","dest":"/srv/x"}`},
		{"file.list", `{"path":"/srv","offset":-5}`},
	}
	for _, c := range bad {
		if err := validate(t, c.typ, c.p); err == nil {
			t.Errorf("%s %s accepted", c.typ, c.p)
		}
	}
}

func TestFileAuditFieldsNeverIncludeContent(t *testing.T) {
	f := FileAuditFields("file.upload", json.RawMessage(`{"path":"/srv/a","content_base64":"c2VjcmV0","final":true}`))
	if f["path"] != "/srv/a" || f["final_chunk"] != true {
		t.Fatalf("fields = %v", f)
	}
	for k := range f {
		if strings.Contains(k, "content") {
			t.Fatalf("content leaked into audit: %v", f)
		}
	}
	if FileAuditFields("system.info", json.RawMessage(`{"path":"/x"}`)) != nil {
		t.Fatal("non-file type produced fields")
	}
}
