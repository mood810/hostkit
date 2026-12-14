// Package backups holds the pure logic of Phase 7: policy validation,
// schedule evaluation (presets and 5-field cron on local wall-clock time),
// GFS retention planning and restic repository addressing.
//
// Technology choice: restic. It provides client-side authenticated
// encryption (AES-256-CTR + Poly1305-AES) before data leaves the server,
// incremental content-addressed snapshots, native S3/R2/B2/GCS/SFTP/REST
// backends, bandwidth limits and integrity checks. Database backups stream
// pg_dump / mysqldump output into restic so they are transaction-consistent
// rather than copies of live data files.
package backups

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// Kinds of backup.
var Kinds = map[string]string{
	"filesystem":     "Selected directories",
	"full":           "Full server filesystem (system pseudo-filesystems excluded)",
	"config":         "System configuration (/etc, crontabs, systemd units)",
	"postgres":       "PostgreSQL logical dump (pg_dump, transaction-consistent)",
	"mysql":          "MySQL/MariaDB dump (--single-transaction)",
	"docker_volumes": "Docker named volumes",
}

// Destination kinds.
var DestinationKinds = map[string]bool{"s3": true, "r2": true, "b2": true, "gcs": true, "sftp": true, "rest": true}

// FullExcludes are always excluded from full backups.
var FullExcludes = []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/mnt", "/media", "/lost+found", "/var/cache", "/var/lib/docker/overlay2", "/swapfile"}

// ConfigPaths are backed up by "config" backups.
var ConfigPaths = []string{"/etc", "/var/spool/cron", "/usr/local/etc", "/root/.ssh"}

var (
	absPath   = regexp.MustCompile(`^/[A-Za-z0-9._@:+=,/ -]{0,1000}$`)
	globPath  = regexp.MustCompile(`^[A-Za-z0-9._@:+=,/*?\[\] -]{1,1000}$`)
	identName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	hhmm      = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
	bucketRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$`)
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	userRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	prefixRe  = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,512}$`)
)

// Policy is the scheduling/retention subset validated here.
type Policy struct {
	Name           string
	Kind           string
	IncludePaths   []string
	ExcludePaths   []string
	Targets        []string
	Schedule       string
	ScheduleTime   string
	Timezone       string
	WindowMinutes  int
	Retention      Retention
	DestinationIDs []string
}

// Retention counts (restic --keep-* semantics).
type Retention struct {
	Last    int `json:"keep_last"`
	Hourly  int `json:"keep_hourly"`
	Daily   int `json:"keep_daily"`
	Weekly  int `json:"keep_weekly"`
	Monthly int `json:"keep_monthly"`
	Yearly  int `json:"keep_yearly"`
}

// Validate normalises and checks a policy.
func (p *Policy) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 200 {
		return errors.New("name is required (max 200 characters)")
	}
	if _, ok := Kinds[p.Kind]; !ok {
		return errors.New("unknown backup kind")
	}
	if len(p.DestinationIDs) == 0 {
		return errors.New("at least one off-server destination is required")
	}
	if len(p.DestinationIDs) > 5 {
		return errors.New("at most 5 destination copies")
	}
	if len(p.IncludePaths) > 100 || len(p.ExcludePaths) > 200 || len(p.Targets) > 100 {
		return errors.New("too many paths or targets")
	}
	for _, s := range p.IncludePaths {
		if !absPath.MatchString(s) || strings.Contains(s, "..") {
			return fmt.Errorf("include path %q must be an absolute path", s)
		}
	}
	for _, s := range p.ExcludePaths {
		if !globPath.MatchString(s) || strings.Contains(s, "..") || strings.HasPrefix(s, "-") {
			return fmt.Errorf("invalid exclude pattern %q", s)
		}
	}
	for _, s := range p.Targets {
		if !identName.MatchString(s) {
			return fmt.Errorf("invalid target name %q", s)
		}
	}
	switch p.Kind {
	case "filesystem":
		if len(p.IncludePaths) == 0 {
			return errors.New("filesystem backups need at least one include path")
		}
	case "postgres", "mysql":
		if len(p.Targets) == 0 {
			return errors.New("database backups need at least one database name")
		}
	case "docker_volumes":
		if len(p.Targets) == 0 {
			return errors.New("docker volume backups need at least one volume name")
		}
	}
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil {
		return errors.New("unknown timezone")
	}
	if p.ScheduleTime == "" {
		p.ScheduleTime = "02:00"
	}
	if !hhmm.MatchString(p.ScheduleTime) {
		return errors.New("schedule time must be HH:MM")
	}
	if _, err := ParseSchedule(p.Schedule, p.ScheduleTime); err != nil {
		return err
	}
	r := p.Retention
	if r.Last < 0 || r.Hourly < 0 || r.Daily < 0 || r.Weekly < 0 || r.Monthly < 0 || r.Yearly < 0 {
		return errors.New("retention counts cannot be negative")
	}
	if r.Last+r.Hourly+r.Daily+r.Weekly+r.Monthly+r.Yearly == 0 {
		return errors.New("retention must keep at least one backup")
	}
	return nil
}

// ---------------------------------------------------------------- schedule

// Schedule is a parsed cron-like schedule.
type Schedule struct {
	Manual                       bool
	min, hour, dom, month, dow   [64]bool
	domStar, dowStar             bool
}

// ParseSchedule accepts hourly|daily|weekly|monthly|manual|cron:<m h dom mon dow>.
// Presets fire at ScheduleTime (hourly uses its minute; weekly on Sunday;
// monthly on day 1).
func ParseSchedule(s, at string) (Schedule, error) {
	h, m := 2, 0
	if hhmm.MatchString(at) {
		h, _ = strconv.Atoi(at[:2])
		m, _ = strconv.Atoi(at[3:])
	}
	var expr string
	switch s {
	case "manual":
		return Schedule{Manual: true}, nil
	case "hourly":
		expr = fmt.Sprintf("%d * * * *", m)
	case "daily", "":
		expr = fmt.Sprintf("%d %d * * *", m, h)
	case "weekly":
		expr = fmt.Sprintf("%d %d * * 0", m, h)
	case "monthly":
		expr = fmt.Sprintf("%d %d 1 * *", m, h)
	default:
		if !strings.HasPrefix(s, "cron:") {
			return Schedule{}, errors.New("schedule must be hourly, daily, weekly, monthly, manual or cron:<expr>")
		}
		expr = strings.TrimSpace(strings.TrimPrefix(s, "cron:"))
	}
	f := strings.Fields(expr)
	if len(f) != 5 {
		return Schedule{}, errors.New("cron expression needs 5 fields")
	}
	var sc Schedule
	specs := []struct {
		dst      *[64]bool
		lo, hi   int
	}{{&sc.min, 0, 59}, {&sc.hour, 0, 23}, {&sc.dom, 1, 31}, {&sc.month, 1, 12}, {&sc.dow, 0, 7}}
	for i, sp := range specs {
		if err := parseField(f[i], sp.lo, sp.hi, sp.dst); err != nil {
			return Schedule{}, fmt.Errorf("cron field %d: %w", i+1, err)
		}
	}
	if sc.dow[7] {
		sc.dow[0] = true
	}
	sc.domStar, sc.dowStar = f[2] == "*", f[4] == "*"
	return sc, nil
}

func parseField(f string, lo, hi int, dst *[64]bool) error {
	for _, part := range strings.Split(f, ",") {
		step := 1
		if i := strings.IndexByte(part, '/'); i >= 0 {
			n, err := strconv.Atoi(part[i+1:])
			if err != nil || n < 1 {
				return errors.New("bad step")
			}
			step, part = n, part[:i]
		}
		a, b := lo, hi
		if part != "*" {
			if i := strings.IndexByte(part, '-'); i >= 0 {
				x, e1 := strconv.Atoi(part[:i])
				y, e2 := strconv.Atoi(part[i+1:])
				if e1 != nil || e2 != nil {
					return errors.New("bad range")
				}
				a, b = x, y
			} else {
				x, err := strconv.Atoi(part)
				if err != nil {
					return errors.New("bad value")
				}
				a, b = x, x
				if step > 1 {
					b = hi
				}
			}
		}
		if a < lo || b > hi || a > b {
			return errors.New("value out of range")
		}
		for v := a; v <= b; v += step {
			dst[v] = true
		}
	}
	return nil
}

func (s Schedule) matches(t time.Time) bool {
	if !s.min[t.Minute()] || !s.hour[t.Hour()] || !s.month[int(t.Month())] {
		return false
	}
	d, w := s.dom[t.Day()], s.dow[int(t.Weekday())]
	switch {
	case s.domStar && s.dowStar:
		return true
	case s.domStar:
		return w
	case s.dowStar:
		return d
	default:
		return d || w
	}
}

// Next returns the first firing strictly after t, evaluated on wall-clock
// time in loc. Zero time for manual schedules or none within ~1 year.
func (s Schedule) Next(t time.Time, loc *time.Location) time.Time {
	if s.Manual {
		return time.Time{}
	}
	c := t.In(loc).Truncate(time.Minute).Add(time.Minute)
	for i := 0; i < 366*24*60; i++ {
		if s.matches(c) {
			return c.UTC()
		}
		c = c.Add(time.Minute)
	}
	return time.Time{}
}

// Due reports whether a firing happened in (last, now]; with a backup window
// a firing older than window is considered missed and skipped.
func (s Schedule) Due(last, now time.Time, loc *time.Location, window time.Duration) (time.Time, bool) {
	if s.Manual {
		return time.Time{}, false
	}
	from := last
	if from.IsZero() || now.Sub(from) > 48*time.Hour {
		from = now.Add(-2 * time.Minute)
	}
	var fired time.Time
	for n := s.Next(from, loc); !n.IsZero() && !n.After(now); n = s.Next(n, loc) {
		fired = n
	}
	if fired.IsZero() {
		return time.Time{}, false
	}
	if window > 0 && now.Sub(fired) > window {
		return fired, false
	}
	return fired, true
}

// ---------------------------------------------------------------- retention

// Point is a recovery point considered by retention.
type Point struct {
	ID       string
	Time     time.Time
	Locked   bool
	Verified bool // integrity_ok or restore_tested
}

// Plan is the outcome of retention.
type Plan struct {
	Keep   map[string]string // id -> reason
	Delete []string
}

// PlanRetention applies GFS rules (newest first, one per bucket) to the
// points of one server/policy/destination. Invariants: locked points are
// never deleted, and the newest verified point is never deleted, so the only
// verified recovery point can never expire. Unverified points newer than the
// newest verified one are also kept (they may still verify).
func PlanRetention(points []Point, r Retention, loc *time.Location) Plan {
	if loc == nil {
		loc = time.UTC
	}
	ps := append([]Point(nil), points...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Time.After(ps[j].Time) })
	keep := map[string]string{}
	add := func(id, why string) {
		if _, ok := keep[id]; !ok {
			keep[id] = why
		}
	}
	for i := 0; i < len(ps) && i < r.Last; i++ {
		add(ps[i].ID, "latest")
	}
	bucket := func(n int, name string, key func(time.Time) string) {
		seen := map[string]bool{}
		for _, p := range ps {
			if len(seen) >= n {
				return
			}
			k := key(p.Time.In(loc))
			if !seen[k] {
				seen[k] = true
				add(p.ID, name)
			}
		}
	}
	bucket(r.Hourly, "hourly", func(t time.Time) string { return t.Format("2006-01-02T15") })
	bucket(r.Daily, "daily", func(t time.Time) string { return t.Format("2006-01-02") })
	bucket(r.Weekly, "weekly", func(t time.Time) string { y, w := t.ISOWeek(); return fmt.Sprintf("%d-%02d", y, w) })
	bucket(r.Monthly, "monthly", func(t time.Time) string { return t.Format("2006-01") })
	bucket(r.Yearly, "yearly", func(t time.Time) string { return t.Format("2006") })
	newestVerified := -1
	for i, p := range ps {
		if p.Verified {
			newestVerified = i
			break
		}
	}
	for i, p := range ps {
		if p.Locked {
			keep[p.ID] = "locked"
		} else if i == newestVerified {
			add(p.ID, "last verified recovery point")
		} else if newestVerified == -1 || i < newestVerified {
			if !p.Verified {
				add(p.ID, "awaiting verification")
			}
		}
	}
	var del []string
	for _, p := range ps {
		if _, ok := keep[p.ID]; !ok {
			del = append(del, p.ID)
		}
	}
	return Plan{Keep: keep, Delete: del}
}

// ---------------------------------------------------------------- destinations

// DestConfig is the non-secret part of a destination.
type DestConfig struct {
	Endpoint string `json:"endpoint,omitempty"`
	Bucket   string `json:"bucket,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Region   string `json:"region,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	User     string `json:"user,omitempty"`
	Path     string `json:"path,omitempty"`
	URL      string `json:"url,omitempty"`
	// AccountID for Cloudflare R2 (builds the endpoint).
	AccountID string `json:"account_id,omitempty"`
}

// DestSecrets are sealed at rest and only ever sent to an agent executing
// a backup operation for this destination.
type DestSecrets struct {
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	B2AccountID     string `json:"b2_account_id,omitempty"`
	B2AccountKey    string `json:"b2_account_key,omitempty"`
	GoogleProjectID string `json:"google_project_id,omitempty"`
	GoogleCredsJSON string `json:"google_credentials_json,omitempty"`
	SFTPPrivateKey  string `json:"sftp_private_key,omitempty"`
	SFTPKnownHosts  string `json:"sftp_known_hosts,omitempty"`
	RESTUser        string `json:"rest_user,omitempty"`
	RESTPassword    string `json:"rest_password,omitempty"`
}

// ValidateDest checks a destination definition.
func ValidateDest(kind string, c *DestConfig, s DestSecrets, creating bool) error {
	if !DestinationKinds[kind] {
		return errors.New("unknown destination kind")
	}
	if c.Prefix != "" && (!prefixRe.MatchString(c.Prefix) || strings.Contains(c.Prefix, "..")) {
		return errors.New("invalid prefix")
	}
	c.Prefix = strings.Trim(c.Prefix, "/")
	switch kind {
	case "s3", "r2":
		if !bucketRe.MatchString(c.Bucket) {
			return errors.New("bucket is required")
		}
		if kind == "r2" && c.Endpoint == "" {
			if !identName.MatchString(c.AccountID) {
				return errors.New("Cloudflare account ID or endpoint is required")
			}
			c.Endpoint = "https://" + c.AccountID + ".r2.cloudflarestorage.com"
		}
		if c.Endpoint != "" {
			u, err := url.Parse(c.Endpoint)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				return errors.New("endpoint must be an https URL")
			}
		}
		if creating && (s.AccessKeyID == "" || s.SecretAccessKey == "") {
			return errors.New("access key ID and secret access key are required")
		}
	case "b2":
		if !bucketRe.MatchString(c.Bucket) {
			return errors.New("bucket is required")
		}
		if creating && (s.B2AccountID == "" || s.B2AccountKey == "") {
			return errors.New("B2 key ID and application key are required")
		}
	case "gcs":
		if !bucketRe.MatchString(c.Bucket) {
			return errors.New("bucket is required")
		}
		if creating && s.GoogleCredsJSON == "" {
			return errors.New("service account JSON is required")
		}
	case "sftp":
		if !hostRe.MatchString(c.Host) || !userRe.MatchString(c.User) {
			return errors.New("host and user are required")
		}
		if c.Port == 0 {
			c.Port = 22
		}
		if c.Port < 1 || c.Port > 65535 {
			return errors.New("invalid port")
		}
		if !absPath.MatchString(c.Path) {
			return errors.New("remote path must be absolute")
		}
		if creating && (s.SFTPPrivateKey == "" || s.SFTPKnownHosts == "") {
			return errors.New("private key and known_hosts entry are required (host keys are always verified)")
		}
	case "rest":
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("REST server URL must be https without embedded credentials")
		}
	}
	return nil
}

// Repository returns the restic repository string for one server. Each
// server gets its own repository under the destination prefix so retention
// and key handling are isolated per server.
func Repository(kind string, c DestConfig, serverID string) string {
	sub := path.Join(c.Prefix, "hostkit", serverID)
	switch kind {
	case "s3", "r2":
		ep := c.Endpoint
		if ep == "" {
			ep = "https://s3.amazonaws.com"
		}
		return "s3:" + strings.TrimRight(ep, "/") + "/" + c.Bucket + "/" + sub
	case "b2":
		return "b2:" + c.Bucket + ":" + sub
	case "gcs":
		return "gs:" + c.Bucket + ":/" + sub
	case "sftp":
		return fmt.Sprintf("sftp:%s@%s:%s", c.User, c.Host, path.Join(c.Path, sub))
	case "rest":
		return "rest:" + strings.TrimRight(c.URL, "/") + "/" + sub
	}
	return ""
}

// Env returns restic environment variables for the destination secrets.
func Env(kind string, c DestConfig, s DestSecrets) []string {
	var e []string
	switch kind {
	case "s3", "r2":
		e = append(e, "AWS_ACCESS_KEY_ID="+s.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+s.SecretAccessKey)
		if c.Region != "" {
			e = append(e, "AWS_DEFAULT_REGION="+c.Region)
		} else if kind == "r2" {
			e = append(e, "AWS_DEFAULT_REGION=auto")
		}
	case "b2":
		e = append(e, "B2_ACCOUNT_ID="+s.B2AccountID, "B2_ACCOUNT_KEY="+s.B2AccountKey)
	case "gcs":
		e = append(e, "GOOGLE_PROJECT_ID="+s.GoogleProjectID)
	case "rest":
		if s.RESTUser != "" {
			e = append(e, "RESTIC_REST_USERNAME="+s.RESTUser, "RESTIC_REST_PASSWORD="+s.RESTPassword)
		}
	}
	return e
}

// Mask redacts secrets for API responses: only which fields are set.
func Mask(s DestSecrets) map[string]bool {
	return map[string]bool{
		"access_key_id": s.AccessKeyID != "", "secret_access_key": s.SecretAccessKey != "",
		"b2_account_id": s.B2AccountID != "", "b2_account_key": s.B2AccountKey != "",
		"google_credentials_json": s.GoogleCredsJSON != "", "sftp_private_key": s.SFTPPrivateKey != "",
		"sftp_known_hosts": s.SFTPKnownHosts != "", "rest_password": s.RESTPassword != "",
	}
}

// Merge keeps existing secrets for fields left empty on update.
func Merge(old, in DestSecrets) DestSecrets {
	pick := func(a, b string) string {
		if b != "" {
			return b
		}
		return a
	}
	return DestSecrets{
		AccessKeyID: pick(old.AccessKeyID, in.AccessKeyID), SecretAccessKey: pick(old.SecretAccessKey, in.SecretAccessKey),
		B2AccountID: pick(old.B2AccountID, in.B2AccountID), B2AccountKey: pick(old.B2AccountKey, in.B2AccountKey),
		GoogleProjectID: pick(old.GoogleProjectID, in.GoogleProjectID), GoogleCredsJSON: pick(old.GoogleCredsJSON, in.GoogleCredsJSON),
		SFTPPrivateKey: pick(old.SFTPPrivateKey, in.SFTPPrivateKey), SFTPKnownHosts: pick(old.SFTPKnownHosts, in.SFTPKnownHosts),
		RESTUser: pick(old.RESTUser, in.RESTUser), RESTPassword: pick(old.RESTPassword, in.RESTPassword),
	}
}
