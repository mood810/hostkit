package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupHandlersRegistered(t *testing.T) {
	for _, op := range []string{"backup.init", "backup.run", "backup.check", "backup.forget"} {
		if handlers[op] == nil {
			t.Errorf("%s not registered", op)
		}
	}
}

func TestValidRunParamsRejectsUnsafeInput(t *testing.T) {
	id := "11111111-2222-3333-4444-555555555555"
	bad := []bkRunParams{
		{JobID: "x", Kind: "filesystem", Paths: []string{"/etc"}},
		{JobID: id, Kind: "filesystem", Paths: []string{"/etc/../root"}},
		{JobID: id, Kind: "filesystem", Paths: []string{"/etc"}, Excludes: []string{"--password-command=sh"}},
		{JobID: id, Kind: "postgres", Targets: []string{"db; rm -rf /"}},
		{JobID: id, Kind: "postgres"},
		{JobID: id, Kind: "nope", Paths: []string{"/etc"}},
	}
	for i, p := range bad {
		if err := validRunParams(&p); err == nil {
			t.Errorf("case %d: expected rejection", i)
		}
	}
	ok := bkRunParams{JobID: id, Kind: "postgres", Targets: []string{"app_db"}}
	if err := validRunParams(&ok); err != nil {
		t.Fatal(err)
	}
}

func TestParseSummary(t *testing.T) {
	out := `{"message_type":"status","percent_done":0.5}
{"message_type":"summary","snapshot_id":"abcdef1234","files_new":3,"total_files_processed":10,"data_added":42,"total_bytes_processed":100}`
	s, ok := parseSummary([]byte(out))
	if !ok || s.SnapshotID != "abcdef1234" || s.DataAdded != 42 || s.TotalFilesProcessed != 10 {
		t.Fatalf("got %+v %v", s, ok)
	}
}

func TestResticEnvKeepsSecretsOffCommandLine(t *testing.T) {
	c := bkCreds{Repository: "sftp:u@h:/b", Password: "pw-secret", Env: []string{"AWS_ACCESS_KEY_ID=AK", "AWS_SECRET_ACCESS_KEY=SK"}, SFTPPrivateKey: "KEY", SFTPKnownHosts: "h ssh-ed25519 X"}
	env, flags, cleanup, err := resticEnv(c)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(append(env, flags...), " ")
	for _, s := range []string{"pw-secret", "SK", "KEY"} {
		if strings.Contains(joined, "="+s) || strings.Contains(joined, " "+s+" ") {
			t.Errorf("secret %q leaked into env/flags", s)
		}
	}
	var pwFile string
	for _, e := range env {
		if strings.HasPrefix(e, "RESTIC_PASSWORD_FILE=") {
			pwFile = strings.TrimPrefix(e, "RESTIC_PASSWORD_FILE=")
		}
	}
	b, err := os.ReadFile(pwFile)
	if err != nil || string(b) != "pw-secret" {
		t.Fatalf("password file: %v %q", err, b)
	}
	st, _ := os.Stat(pwFile)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("password file mode %v", st.Mode().Perm())
	}
	dir := filepath.Dir(pwFile)
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("temporary secrets directory not removed")
	}
	_ = json.Valid
}
