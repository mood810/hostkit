package main

// Phase 8: restores and automated restore tests with restic. Credentials are
// fetched from the API exactly like backups (see phase7_backups.go). Fixed
// argument lists only; no shell.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func init() {
	handlers["restore.preflight"] = runRestorePreflight
	handlers["restore.run"] = runRestoreRun
	handlers["restore.test"] = runRestoreTest
}

var rsKinds = map[string]bool{"full": true, "directory": true, "file": true, "postgres": true, "mysql": true, "docker_volume": true, "config": true}

type rsPreflightParams struct {
	JobID         string   `json:"job_id,omitempty"`
	DestinationID string   `json:"destination_id"`
	SnapshotID    string   `json:"snapshot_id"`
	Mode          string   `json:"mode"`
	TargetPath    string   `json:"target_path"`
	Paths         []string `json:"paths"`
	SizeBytes     int64    `json:"size_bytes"`
	Overwrite     bool     `json:"overwrite"`
	Kind          string   `json:"kind,omitempty"`
}

type rsRunParams struct {
	JobID          string   `json:"job_id"`
	DestinationID  string   `json:"destination_id"`
	SnapshotID     string   `json:"snapshot_id"`
	Kind           string   `json:"kind"`
	Mode           string   `json:"mode"`
	TargetPath     string   `json:"target_path"`
	Paths          []string `json:"paths"`
	Targets        []string `json:"targets"`
	TargetDatabase string   `json:"target_database"`
	Overwrite      bool     `json:"overwrite"`
}

type rsTestParams struct {
	TestID        string `json:"test_id"`
	DestinationID string `json:"destination_id"`
	SnapshotID    string `json:"snapshot_id"`
	Kind          string `json:"kind"`
	SandboxDir    string `json:"sandbox_dir"`
}

func rsSafePath(p string) bool { return bkPathRe.MatchString(p) && !strings.Contains(p, "..") }

func rsValidPaths(target string, paths []string) error {
	if target != "" && !rsSafePath(target) {
		return errors.New("invalid target path")
	}
	if len(paths) > 100 {
		return errors.New("too many paths")
	}
	for _, p := range paths {
		if !rsSafePath(p) {
			return fmt.Errorf("invalid path %q", p)
		}
	}
	return nil
}

// freeBytes returns the bytes available to unprivileged users at the nearest existing ancestor of p.
func freeBytes(p string) (int64, string, error) {
	dir := p
	for {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return 0, dir, err
	}
	return int64(s.Bavail) * int64(s.Bsize), dir, nil
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".edgicode-preflight-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

type preflightReport struct {
	OK          bool     `json:"ok"`
	TargetPath  string   `json:"target_path"`
	CheckedDir  string   `json:"checked_dir"`
	FreeBytes   int64    `json:"free_bytes"`
	NeededBytes int64    `json:"needed_bytes"`
	Writable    bool     `json:"writable"`
	Conflicts   []string `json:"conflicts"`
	Errors      []string `json:"errors"`
	Warnings    []string `json:"warnings"`
}

// preflight performs the local checks; it does not contact the repository.
func preflight(p rsPreflightParams) preflightReport {
	target := p.TargetPath
	if p.Mode == "original" || target == "" {
		target = "/"
	}
	rep := preflightReport{TargetPath: target, NeededBytes: p.SizeBytes, Conflicts: []string{}, Errors: []string{}, Warnings: []string{}}
	free, dir, err := freeBytes(target)
	rep.CheckedDir = dir
	if err != nil {
		rep.Errors = append(rep.Errors, "cannot read free disk space: "+err.Error())
	} else {
		rep.FreeBytes = free
		// 10% headroom.
		if p.SizeBytes > 0 && free < p.SizeBytes+p.SizeBytes/10 {
			rep.Errors = append(rep.Errors, fmt.Sprintf("insufficient disk space: %d bytes free, %d needed", free, p.SizeBytes))
		}
	}
	rep.Writable = writable(dir)
	if !rep.Writable {
		rep.Errors = append(rep.Errors, "target directory is not writable: "+dir)
	}
	for _, sp := range p.Paths {
		dest := sp
		if p.Mode == "alternate" {
			dest = filepath.Join(target, sp)
		}
		if _, err := os.Lstat(dest); err == nil {
			if len(rep.Conflicts) < 200 {
				rep.Conflicts = append(rep.Conflicts, dest)
			}
		}
	}
	if p.Mode == "alternate" {
		if ents, err := os.ReadDir(target); err == nil && len(ents) > 0 && len(p.Paths) == 0 {
			rep.Conflicts = append(rep.Conflicts, target)
		}
	}
	if len(rep.Conflicts) > 0 {
		if p.Overwrite {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d existing path(s) will be overwritten", len(rep.Conflicts)))
		} else {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%d existing path(s) would be overwritten; confirm overwrite or choose an alternate directory", len(rep.Conflicts)))
		}
	}
	rep.OK = len(rep.Errors) == 0
	return rep
}

func runRestorePreflight(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p rsPreflightParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.DestinationID) || !bkSnapRe.MatchString(p.SnapshotID) ||
		(p.Mode != "original" && p.Mode != "alternate") {
		return opResult{}, errors.New("invalid parameters")
	}
	if err := rsValidPaths(p.TargetPath, p.Paths); err != nil {
		return opResult{}, err
	}
	pr(50, "checking target")
	rep := preflight(p)
	for _, e := range missingTools(p.Kind) {
		rep.Errors = append(rep.Errors, e)
	}
	rep.OK = len(rep.Errors) == 0
	out := "preflight passed"
	if !rep.OK {
		out = "preflight failed: " + strings.Join(rep.Errors, "; ")
	}
	return opResult{Output: out, Result: rep}, nil
}

type resticRestoreStatus struct {
	MessageType   string  `json:"message_type"`
	PercentDone   float64 `json:"percent_done"`
	FilesRestored int64   `json:"files_restored"`
	TotalFiles    int64   `json:"total_files"`
	BytesRestored int64   `json:"bytes_restored"`
	TotalBytes    int64   `json:"total_bytes"`
}

// parseRestoreOutput returns the last status/summary line of `restic restore --json`.
func parseRestoreOutput(out []byte) (resticRestoreStatus, bool) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var last resticRestoreStatus
	found := false
	for sc.Scan() {
		var m resticRestoreStatus
		if json.Unmarshal(sc.Bytes(), &m) == nil && (m.MessageType == "summary" || m.MessageType == "status") {
			if !found || m.MessageType == "summary" || last.MessageType != "summary" {
				last, found = m, true
			}
		}
	}
	return last, found
}

func restoreArgs(snap, target string, paths []string, overwrite bool) []string {
	args := []string{"restore", snap, "--target", target, "--json"}
	for _, p := range paths {
		args = append(args, "--include", p)
	}
	if !overwrite {
		args = append(args, "--overwrite", "never")
	}
	return args
}

func runRestoreRun(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p rsRunParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.JobID) || !bkUUIDRe.MatchString(p.DestinationID) ||
		!bkSnapRe.MatchString(p.SnapshotID) || !rsKinds[p.Kind] || (p.Mode != "original" && p.Mode != "alternate") {
		return opResult{}, errors.New("invalid parameters")
	}
	if err := rsValidPaths(p.TargetPath, p.Paths); err != nil {
		return opResult{}, err
	}
	for _, t := range p.Targets {
		if !bkNameRe.MatchString(t) {
			return opResult{}, errors.New("invalid database name")
		}
	}
	if p.TargetDatabase != "" && !bkNameRe.MatchString(p.TargetDatabase) {
		return opResult{}, errors.New("invalid target database")
	}
	target := p.TargetPath
	if p.Mode == "original" || target == "" {
		target = "/"
	}
	return withRepo(ctx, cfg, p.JobID, p.DestinationID, func(env, flags []string, c bkCreds) (opResult, error) {
		if p.Kind == "postgres" || p.Kind == "mysql" {
			return restoreDatabase(ctx, env, flags, p, pr)
		}
		if target != "/" {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return opResult{}, fmt.Errorf("cannot create target directory: %v", err)
			}
		}
		pr(10, "restoring snapshot "+p.SnapshotID[:8])
		out, err := restic(ctx, env, flags, restoreArgs(p.SnapshotID, target, p.Paths, p.Overwrite)...)
		st, _ := parseRestoreOutput(out)
		res := map[string]any{"files_restored": st.FilesRestored, "bytes_restored": st.BytesRestored, "target_path": target}
		if err != nil {
			return opResult{Output: limit(string(out), 4000), Result: res}, err
		}
		pr(100, "restore complete")
		return opResult{Output: fmt.Sprintf("restored %d files (%d bytes) to %s", st.FilesRestored, st.BytesRestored, target), Result: res}, nil
	})
}

// restoreDatabase restores dumps into a private scratch directory and loads
// them with pg_restore or mysql.
func restoreDatabase(ctx context.Context, env, flags []string, p rsRunParams, pr progressFn) (opResult, error) {
	scratch, err := os.MkdirTemp("/var/tmp", "edgicode-restore-db-")
	if err != nil {
		return opResult{}, err
	}
	defer os.RemoveAll(scratch)
	pr(10, "downloading database dump")
	out, err := restic(ctx, env, flags, "restore", p.SnapshotID, "--target", scratch, "--json")
	if err != nil {
		return opResult{Output: limit(string(out), 4000)}, err
	}
	ext := ".dump"
	if p.Kind == "mysql" {
		ext = ".sql"
	}
	var dumps []string
	_ = filepath.WalkDir(scratch, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ext) && strings.HasPrefix(d.Name(), p.Kind+"-") {
			dumps = append(dumps, path)
		}
		return nil
	})
	if len(dumps) == 0 {
		return opResult{}, errors.New("no database dump found in snapshot")
	}
	var log []string
	var total int64
	for i, f := range dumps {
		db := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), p.Kind+"-"), ext)
		if len(p.Targets) > 0 && !contains(p.Targets, db) {
			continue
		}
		dest := db
		if p.TargetDatabase != "" {
			dest = p.TargetDatabase
		}
		if !bkNameRe.MatchString(dest) {
			return opResult{}, errors.New("invalid database name in dump")
		}
		pr(30+60*i/len(dumps), "loading database "+dest)
		st, _ := os.Stat(f)
		if st != nil {
			total += st.Size()
		}
		if p.Kind == "postgres" {
			if !lookPath("pg_restore") {
				return opResult{}, errors.New("pg_restore is not installed on this server")
			}
			_ = os.Chmod(scratch, 0o755)
			_ = filepath.WalkDir(scratch, func(path string, d fs.DirEntry, err error) error {
				if err == nil {
					_ = os.Chmod(path, 0o755)
				}
				return nil
			})
			args := []string{"-u", "postgres", "--", "pg_restore", "--no-password", "--create", "--if-exists", "--clean", "-d", "postgres", f}
			if p.TargetDatabase != "" {
				args = []string{"-u", "postgres", "--", "pg_restore", "--no-password", "--if-exists", "--clean", "-d", dest, f}
			}
			o, err := privExec(ctx, privOpts{Combined: true}, "runuser", args...)
			if err != nil {
				return opResult{Output: limit(string(o), 4000)}, fmt.Errorf("pg_restore %s: %v", dest, err)
			}
		} else {
			cli := "mysql"
			if !lookPath(cli) {
				if lookPath("mariadb") {
					cli = "mariadb"
				} else {
					return opResult{}, errors.New("mysql client is not installed on this server")
				}
			}
			data, err := os.ReadFile(f)
			if err != nil {
				return opResult{}, err
			}
			if o, err := privExec(ctx, privOpts{Combined: true}, cli, "-e", "CREATE DATABASE IF NOT EXISTS `"+dest+"`"); err != nil {
				return opResult{Output: limit(string(o), 4000)}, err
			}
			if o, err := privExec(ctx, privOpts{Stdin: data, Combined: true}, cli, dest); err != nil {
				return opResult{Output: limit(string(o), 4000)}, fmt.Errorf("mysql %s: %v", dest, err)
			}
		}
		log = append(log, "restored database "+dest)
	}
	pr(100, "database restore complete")
	return opResult{Output: strings.Join(log, "\n"), Result: map[string]any{"files_restored": len(log), "bytes_restored": total, "databases": log}}, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

type verifyResult struct {
	Files    int64             `json:"files"`
	Bytes    int64             `json:"bytes"`
	Errors   []string          `json:"errors"`
	Checksum string            `json:"checksum"`
	Samples  map[string]string `json:"samples"`
}

// verifyTree reads every regular file, computing sha256 checksums. A file
// that cannot be read fully fails the verification.
func verifyTree(root string) verifyResult {
	v := verifyResult{Errors: []string{}, Samples: map[string]string{}}
	agg := sha256.New()
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			v.Errors = append(v.Errors, err.Error())
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			v.Errors = append(v.Errors, err.Error())
			return nil
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			v.Errors = append(v.Errors, fmt.Sprintf("%s: %v", path, err))
			return nil
		}
		sum := hex.EncodeToString(h.Sum(nil))
		rel, _ := filepath.Rel(root, path)
		agg.Write([]byte(rel + ":" + sum + "\n"))
		if len(v.Samples) < 20 {
			v.Samples[rel] = sum
		}
		v.Files++
		v.Bytes += n
		return nil
	})
	v.Checksum = hex.EncodeToString(agg.Sum(nil))
	return v
}

func runRestoreTest(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p rsTestParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.TestID) || !bkUUIDRe.MatchString(p.DestinationID) || !bkSnapRe.MatchString(p.SnapshotID) {
		return opResult{}, errors.New("invalid parameters")
	}
	started := time.Now()
	sandbox, err := os.MkdirTemp("/tmp", "edgicode-restore-test-")
	if err != nil {
		return opResult{}, err
	}
	defer os.RemoveAll(sandbox)
	return withRepo(ctx, cfg, "", p.DestinationID, func(env, flags []string, c bkCreds) (opResult, error) {
		pr(10, "restoring into isolated sandbox")
		out, err := restic(ctx, env, flags, "restore", p.SnapshotID, "--target", sandbox, "--verify", "--json")
		if err != nil {
			return opResult{Output: limit(string(out), 4000), Result: map[string]any{"status": "failed", "files_verified": 0, "bytes_verified": 0}}, err
		}
		pr(70, "verifying checksums")
		v := verifyTree(sandbox)
		pr(85, "checking database dumps")
		dbOK, dbErrs := checkDumps(ctx, sandbox)
		v.Errors = append(v.Errors, dbErrs...)
		status := "passed"
		if len(v.Errors) > 0 || v.Files == 0 {
			status = "failed"
		}
		res := map[string]any{"status": status, "integrity_ok": status == "passed", "files_verified": v.Files, "bytes_verified": v.Bytes,
			"checksum": v.Checksum, "samples": v.Samples, "errors": v.Errors, "duration_seconds": int(time.Since(started).Seconds())}
		if dbOK != nil {
			res["db_consistent"] = *dbOK
		}
		pr(100, "restore test "+status)
		msg := fmt.Sprintf("restore test %s: %d files, %d bytes verified", status, v.Files, v.Bytes)
		if status == "failed" {
			if v.Files == 0 {
				return opResult{Output: msg, Result: res}, errors.New("restore test failed: no files restored")
			}
			return opResult{Output: msg, Result: res}, errors.New("restore test failed: " + strings.Join(v.Errors[:min(len(v.Errors), 5)], "; "))
		}
		return opResult{Output: msg, Result: res}, nil
	})
}

// missingTools lists binaries a restore of this kind needs but the target lacks.
func missingTools(kind string) []string {
	var out []string
	if !lookPath("restic") {
		out = append(out, "restic is not installed on the target server")
	}
	switch kind {
	case "postgres":
		if !lookPath("pg_restore") {
			out = append(out, "pg_restore is not installed on the target server (install the PostgreSQL client)")
		}
	case "mysql":
		if !lookPath("mysql") && !lookPath("mariadb") {
			out = append(out, "mysql/mariadb client is not installed on the target server")
		}
	}
	return out
}

// checkDumps validates database dumps restored into the sandbox: PostgreSQL
// archives must list cleanly with pg_restore --list, MySQL dumps must end with
// mysqldump's completion marker. Returns nil when no dumps were found.
func checkDumps(ctx context.Context, root string) (*bool, []string) {
	var errs []string
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		switch {
		case strings.HasPrefix(name, "postgres-") && strings.HasSuffix(name, ".dump"):
			found = true
			if !lookPath("pg_restore") {
				errs = append(errs, "pg_restore not installed: cannot check "+name)
				return nil
			}
			c, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			if out, err := exec.CommandContext(c, "pg_restore", "--list", path).CombinedOutput(); err != nil {
				errs = append(errs, fmt.Sprintf("%s: archive unreadable: %s", name, limit(strings.TrimSpace(string(out)), 300)))
			}
		case strings.HasPrefix(name, "mysql-") && strings.HasSuffix(name, ".sql"):
			found = true
			f, err := os.Open(path)
			if err != nil {
				errs = append(errs, name+": "+err.Error())
				return nil
			}
			defer f.Close()
			st, _ := f.Stat()
			off := int64(0)
			if st != nil && st.Size() > 4096 {
				off = st.Size() - 4096
			}
			buf := make([]byte, 4096)
			n, _ := f.ReadAt(buf, off)
			if !bytes.Contains(buf[:n], []byte("Dump completed")) {
				errs = append(errs, name+": dump is truncated (no completion marker)")
			}
		}
		return nil
	})
	if !found {
		return nil, nil
	}
	ok := len(errs) == 0
	return &ok, errs
}
