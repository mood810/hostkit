package main

// Phase 7: backups with restic. Parameters never carry secrets: the agent
// fetches the repository location, password and provider credentials from
// POST /api/v1/agents/backups/credentials while the operation runs. Secrets
// are written to 0600 files in a private temporary directory (removed when
// the operation ends) and referenced by *_FILE variables, so they never
// appear on a command line. Fixed argument lists only; no shell.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func init() {
	handlers["backup.init"] = runBackupInit
	handlers["backup.run"] = runBackupRun
	handlers["backup.check"] = runBackupCheck
	handlers["backup.forget"] = runBackupForget
}

var (
	bkPathRe = regexp.MustCompile(`^/[A-Za-z0-9._@:+=,/ -]{0,1000}$`)
	bkGlobRe = regexp.MustCompile(`^[A-Za-z0-9._@:+=,/*?\[\] -]{1,1000}$`)
	bkNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	bkSnapRe = regexp.MustCompile(`^[a-f0-9]{8,64}$`)
	bkUUIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type bkRunParams struct {
	JobID         string   `json:"job_id"`
	Kind          string   `json:"kind"`
	Paths         []string `json:"paths"`
	Excludes      []string `json:"excludes"`
	Targets       []string `json:"targets"`
	Tags          []string `json:"tags"`
	BandwidthKbps int      `json:"bandwidth_kbps"`
}

type bkRepoParams struct {
	JobID           string `json:"job_id,omitempty"`
	DestinationID   string `json:"destination_id"`
	ReadDataPercent int    `json:"read_data_percent,omitempty"`
	SnapshotID      string `json:"snapshot_id,omitempty"`
}

type bkForgetParams struct {
	DestinationID string   `json:"destination_id"`
	SnapshotIDs   []string `json:"snapshot_ids"`
	Prune         bool     `json:"prune"`
}

type bkCreds struct {
	Repository     string   `json:"repository"`
	Password       string   `json:"password"`
	Env            []string `json:"env"`
	GoogleCreds    string   `json:"google_credentials_json"`
	SFTPPrivateKey string   `json:"sftp_private_key"`
	SFTPKnownHosts string   `json:"sftp_known_hosts"`
	HostTag        string   `json:"host_tag"`
}

func bkDecode(params json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid parameters")
	}
	return nil
}

// fetchBackupCreds asks the API for this operation's credentials. The job
// may be marked running a moment after dispatch, so 403s are retried briefly.
func fetchBackupCreds(ctx context.Context, cfg Config, jobID, destID string) (bkCreds, error) {
	body, _ := json.Marshal(map[string]string{"job_id": jobID, "destination_id": destID})
	var last error
	for attempt := 0; attempt < 6; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.API+"/api/v1/agents/backups/credentials", bytes.NewReader(body))
		if err != nil {
			return bkCreds{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-Token", cfg.Token)
		req.Header.Set("X-Server-ID", cfg.ServerID)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				var c bkCreds
				if err := json.Unmarshal(b, &c); err != nil || c.Repository == "" || c.Password == "" {
					return bkCreds{}, errors.New("API returned incomplete backup credentials")
				}
				return c, nil
			}
			last = fmt.Errorf("credentials request failed (%d): %s", resp.StatusCode, limit(strings.TrimSpace(string(b)), 300))
			if resp.StatusCode != 403 && resp.StatusCode < 500 {
				return bkCreds{}, last
			}
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			return bkCreds{}, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
		}
	}
	return bkCreds{}, last
}

// resticEnv writes secrets into a private directory and returns the
// environment plus extra global flags. cleanup removes the directory.
func resticEnv(c bkCreds) (env, flags []string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "edgicode-backup-")
	if err != nil {
		return nil, nil, func() {}, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	_ = os.Chmod(dir, 0o700)
	write := func(name, data string) (string, error) {
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, []byte(data), 0o600)
	}
	pw, err := write("password", c.Password)
	if err != nil {
		cleanup()
		return nil, nil, func() {}, err
	}
	env = []string{"RESTIC_REPOSITORY=" + c.Repository, "RESTIC_PASSWORD_FILE=" + pw, "RESTIC_CACHE_DIR=/var/cache/edgicode-restic", "HOME=" + dir}
	var awsID, awsKey string
	for _, e := range c.Env {
		switch {
		case strings.HasPrefix(e, "AWS_ACCESS_KEY_ID="):
			awsID = strings.TrimPrefix(e, "AWS_ACCESS_KEY_ID=")
		case strings.HasPrefix(e, "AWS_SECRET_ACCESS_KEY="):
			awsKey = strings.TrimPrefix(e, "AWS_SECRET_ACCESS_KEY=")
		default:
			// Region, B2 and REST credentials (restic only reads these from the environment).
			env = append(env, e)
		}
	}
	if awsID != "" {
		p, err := write("aws-credentials", "[default]\naws_access_key_id = "+awsID+"\naws_secret_access_key = "+awsKey+"\n")
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		env = append(env, "AWS_SHARED_CREDENTIALS_FILE="+p, "AWS_PROFILE=default")
	}
	if c.GoogleCreds != "" {
		p, err := write("gcs.json", c.GoogleCreds)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		env = append(env, "GOOGLE_APPLICATION_CREDENTIALS="+p)
	}
	if strings.HasPrefix(c.Repository, "sftp:") {
		key, err1 := write("sftp-key", strings.TrimSpace(c.SFTPPrivateKey)+"\n")
		kh, err2 := write("known_hosts", strings.TrimSpace(c.SFTPKnownHosts)+"\n")
		if err1 != nil || err2 != nil {
			cleanup()
			return nil, nil, func() {}, errors.New("cannot write sftp credentials")
		}
		userHost := strings.SplitN(strings.TrimPrefix(c.Repository, "sftp:"), ":", 2)[0]
		// Host keys are always verified against the stored known_hosts entry.
		flags = append(flags, "-o", "sftp.command=ssh -i "+key+" -o IdentitiesOnly=yes -o UserKnownHostsFile="+kh+
			" -o StrictHostKeyChecking=yes -o BatchMode=yes "+userHost+" -s sftp")
	}
	return env, flags, cleanup, nil
}

func restic(ctx context.Context, env, flags []string, args ...string) ([]byte, error) {
	if !lookPath("restic") {
		return nil, errors.New("restic is not installed on this server; install it (e.g. apt install restic) to enable backups")
	}
	all := append(append([]string{}, flags...), args...)
	out, err := privExec(ctx, privOpts{Env: env, Combined: false}, "restic", all...)
	if err != nil {
		return out, fmt.Errorf("restic %s: %v: %s", args[0], err, limit(strings.TrimSpace(string(out)), 1500))
	}
	return out, nil
}

func withRepo(ctx context.Context, cfg Config, jobID, destID string, fn func(env, flags []string, c bkCreds) (opResult, error)) (opResult, error) {
	c, err := fetchBackupCreds(ctx, cfg, jobID, destID)
	if err != nil {
		return opResult{}, err
	}
	env, flags, cleanup, err := resticEnv(c)
	if err != nil {
		return opResult{}, err
	}
	defer cleanup()
	return fn(env, flags, c)
}

// backup.init: verify connectivity and create the encrypted repository if needed.
func runBackupInit(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p bkRepoParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.DestinationID) {
		return opResult{}, errors.New("invalid parameters")
	}
	return withRepo(ctx, cfg, "", p.DestinationID, func(env, flags []string, c bkCreds) (opResult, error) {
		pr(30, "checking repository")
		if _, err := restic(ctx, env, flags, "cat", "config", "--no-lock"); err == nil {
			return opResult{Output: "repository reachable and already initialised", Result: map[string]any{"initialised": false}}, nil
		}
		pr(60, "initialising encrypted repository")
		out, err := restic(ctx, env, flags, "init")
		if err != nil {
			return opResult{Output: string(out)}, err
		}
		return opResult{Output: "repository initialised", Result: map[string]any{"initialised": true}}, nil
	})
}

type resticSummary struct {
	MessageType         string  `json:"message_type"`
	SnapshotID          string  `json:"snapshot_id"`
	FilesNew            int64   `json:"files_new"`
	TotalFilesProcessed int64   `json:"total_files_processed"`
	DataAdded           int64   `json:"data_added"`
	TotalBytesProcessed int64   `json:"total_bytes_processed"`
	PercentDone         float64 `json:"percent_done"`
}

func parseSummary(out []byte) (resticSummary, bool) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var s resticSummary
	found := false
	for sc.Scan() {
		var m resticSummary
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.MessageType == "summary" && m.SnapshotID != "" {
			s, found = m, true
		}
	}
	return s, found
}

func validRunParams(p *bkRunParams) error {
	if !bkUUIDRe.MatchString(p.JobID) {
		return errors.New("invalid job id")
	}
	for _, s := range p.Paths {
		if !bkPathRe.MatchString(s) || strings.Contains(s, "..") {
			return errors.New("invalid backup path")
		}
	}
	for _, s := range p.Excludes {
		if !bkGlobRe.MatchString(s) || strings.HasPrefix(s, "-") || strings.Contains(s, "..") {
			return errors.New("invalid exclude pattern")
		}
	}
	for _, s := range append(append([]string{}, p.Targets...), p.Tags...) {
		if !bkNameRe.MatchString(s) {
			return errors.New("invalid target or tag")
		}
	}
	if p.BandwidthKbps < 0 || p.BandwidthKbps > 10_000_000 {
		return errors.New("invalid bandwidth limit")
	}
	switch p.Kind {
	case "filesystem", "full", "config":
		if len(p.Paths) == 0 {
			return errors.New("no paths to back up")
		}
	case "postgres", "mysql", "docker_volumes":
		if len(p.Targets) == 0 {
			return errors.New("no targets to back up")
		}
	default:
		return errors.New("unknown backup kind")
	}
	return nil
}

// backup.run: create one or more snapshots and report them.
func runBackupRun(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p bkRunParams
	if err := bkDecode(params, &p); err != nil {
		return opResult{}, err
	}
	if err := validRunParams(&p); err != nil {
		return opResult{}, err
	}
	return withRepo(ctx, cfg, p.JobID, "", func(env, flags []string, c bkCreds) (opResult, error) {
		base := []string{"backup", "--json", "--host", c.HostTag}
		for _, t := range p.Tags {
			base = append(base, "--tag", t)
		}
		if p.BandwidthKbps > 0 {
			kib := p.BandwidthKbps / 8
			if kib < 1 {
				kib = 1
			}
			base = append(base, "--limit-upload", strconv.Itoa(kib))
		}
		// Make sure the repository exists (first backup to a new destination).
		if _, err := restic(ctx, env, flags, "cat", "config", "--no-lock"); err != nil {
			pr(5, "initialising encrypted repository")
			if _, err := restic(ctx, env, flags, "init"); err != nil {
				return opResult{}, err
			}
		}
		type snap struct {
			SnapshotID     string   `json:"snapshot_id"`
			Paths          []string `json:"paths"`
			FilesNew       int64    `json:"files_new"`
			FilesTotal     int64    `json:"files_total"`
			BytesAdded     int64    `json:"bytes_added"`
			BytesProcessed int64    `json:"bytes_processed"`
		}
		var snaps []snap
		var log []string
		runOne := func(label string, paths []string, args []string) error {
			out, err := restic(ctx, env, flags, args...)
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			s, ok := parseSummary(out)
			if !ok {
				return fmt.Errorf("%s: restic did not report a snapshot", label)
			}
			snaps = append(snaps, snap{s.SnapshotID, paths, s.FilesNew, s.TotalFilesProcessed, s.DataAdded, s.TotalBytesProcessed})
			log = append(log, fmt.Sprintf("%s: snapshot %s, %d files, %d bytes added", label, s.SnapshotID, s.TotalFilesProcessed, s.DataAdded))
			return nil
		}
		switch p.Kind {
		case "filesystem", "full", "config":
			var paths []string
			for _, x := range p.Paths {
				if _, err := os.Stat(hostPath(cfg, x)); err == nil {
					paths = append(paths, x)
				}
			}
			if len(paths) == 0 {
				return opResult{}, errors.New("none of the selected paths exist on this server")
			}
			args := append([]string{}, base...)
			args = append(args, "--one-file-system=false", "--exclude-caches")
			for _, e := range p.Excludes {
				args = append(args, "--exclude", e)
			}
			args = append(args, "--")
			args = append(args, paths...)
			pr(10, "backing up files")
			// --one-file-system=false is the default; drop it for older restic versions.
			args = removeArg(args, "--one-file-system=false")
			if err := runOne("files", paths, args); err != nil {
				return opResult{Output: strings.Join(log, "\n")}, err
			}
		case "postgres":
			if !lookPath("pg_dump") {
				return opResult{}, errors.New("pg_dump is not installed on this server")
			}
			for i, db := range p.Targets {
				pr(10+80*i/len(p.Targets), "dumping PostgreSQL database "+db)
				// pg_dump runs in one transaction (consistent snapshot) as the postgres user.
				args := append(append([]string{}, base...), "--tag", "db-"+db, "--stdin-from-command", "--stdin-filename", "postgres-"+db+".dump",
					"--", "runuser", "-u", "postgres", "--", "pg_dump", "--format=custom", "--no-password", db)
				if err := runOne("postgres "+db, []string{"/postgres-" + db + ".dump"}, args); err != nil {
					return opResult{Output: strings.Join(log, "\n")}, err
				}
			}
		case "mysql":
			dump := "mysqldump"
			if !lookPath(dump) {
				if lookPath("mariadb-dump") {
					dump = "mariadb-dump"
				} else {
					return opResult{}, errors.New("mysqldump is not installed on this server")
				}
			}
			for i, db := range p.Targets {
				pr(10+80*i/len(p.Targets), "dumping MySQL database "+db)
				args := append(append([]string{}, base...), "--tag", "db-"+db, "--stdin-from-command", "--stdin-filename", "mysql-"+db+".sql",
					"--", dump, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--databases", db)
				if err := runOne("mysql "+db, []string{"/mysql-" + db + ".sql"}, args); err != nil {
					return opResult{Output: strings.Join(log, "\n")}, err
				}
			}
		case "docker_volumes":
			for i, v := range p.Targets {
				dir := "/var/lib/docker/volumes/" + v + "/_data"
				if _, err := os.Stat(hostPath(cfg, dir)); err != nil {
					return opResult{Output: strings.Join(log, "\n")}, fmt.Errorf("docker volume %s not found", v)
				}
				pr(10+80*i/len(p.Targets), "backing up docker volume "+v)
				args := append(append([]string{}, base...), "--tag", "volume-"+v, "--", dir)
				if err := runOne("volume "+v, []string{dir}, args); err != nil {
					return opResult{Output: strings.Join(log, "\n")}, err
				}
			}
		}
		pr(95, "upload complete")
		return opResult{Output: strings.Join(log, "\n"), Result: map[string]any{"snapshots": snaps}}, nil
	})
}

func removeArg(args []string, a string) []string {
	out := args[:0]
	for _, x := range args {
		if x != a {
			out = append(out, x)
		}
	}
	return out
}

// backup.check: verify repository structure and re-read part of the data.
func runBackupCheck(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p bkRepoParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.DestinationID) ||
		p.ReadDataPercent < 0 || p.ReadDataPercent > 100 || (p.SnapshotID != "" && !bkSnapRe.MatchString(p.SnapshotID)) {
		return opResult{}, errors.New("invalid parameters")
	}
	return withRepo(ctx, cfg, "", p.DestinationID, func(env, flags []string, c bkCreds) (opResult, error) {
		if p.SnapshotID != "" {
			pr(10, "confirming snapshot exists")
			if _, err := restic(ctx, env, flags, "snapshots", "--json", "--no-lock", p.SnapshotID); err != nil {
				return opResult{}, err
			}
		}
		args := []string{"check"}
		if p.ReadDataPercent > 0 {
			args = append(args, fmt.Sprintf("--read-data-subset=%d%%", p.ReadDataPercent))
		}
		pr(30, "checking repository integrity")
		out, err := restic(ctx, env, flags, args...)
		if err != nil {
			return opResult{Output: string(out)}, err
		}
		return opResult{Output: limit(string(out), maxOutput), Result: map[string]any{"integrity_ok": true, "read_data_percent": p.ReadDataPercent}}, nil
	})
}

// backup.forget: remove snapshots chosen by the retention planner.
func runBackupForget(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p bkForgetParams
	if err := bkDecode(params, &p); err != nil || !bkUUIDRe.MatchString(p.DestinationID) || len(p.SnapshotIDs) == 0 || len(p.SnapshotIDs) > 500 {
		return opResult{}, errors.New("invalid parameters")
	}
	for _, s := range p.SnapshotIDs {
		if !bkSnapRe.MatchString(s) {
			return opResult{}, errors.New("invalid snapshot id")
		}
	}
	return withRepo(ctx, cfg, "", p.DestinationID, func(env, flags []string, c bkCreds) (opResult, error) {
		args := append([]string{"forget"}, p.SnapshotIDs...)
		if p.Prune {
			args = append(args, "--prune")
		}
		pr(20, fmt.Sprintf("removing %d snapshots", len(p.SnapshotIDs)))
		out, err := restic(ctx, env, flags, args...)
		if err != nil {
			return opResult{Output: string(out)}, err
		}
		return opResult{Output: limit(string(out), maxOutput), Result: map[string]any{"forgotten": p.SnapshotIDs}}, nil
	})
}
