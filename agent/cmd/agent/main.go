package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edgicode/edge-dhibix/agent/internal/buffer"
	"github.com/edgicode/edge-dhibix/agent/internal/enrollment"
	"github.com/edgicode/edge-dhibix/agent/internal/identity"
	"github.com/edgicode/edge-dhibix/agent/internal/metrics"
)

// Version is overridable at build time with -ldflags "-X main.Version=...".
var Version = "0.7.0"

// VersionCode is the monotonic integer build number incremented on each release.
const VersionCode = 3

// SchemaVersion of the structured telemetry payload understood by the API.
const SchemaVersion = 2

type Config struct {
	API, Token, ServerID string
	ProcRoot, HostRoot   string
	IdentityFile         string
	SpillFile            string
	SpillMaxBytes        int64
	Interval             time.Duration
	// BacklogSize bounds how many active records stay in memory before spilling.
	BacklogSize int
}

// flushPerTick bounds how many backlogged records are replayed per interval,
// staying well inside the API's per-server ingestion rate limit.
const flushPerTick = 30

// Report is the heartbeat payload. The flat fields are kept for backwards
// compatibility with API versions that predate structured telemetry; Metrics
// carries the full structured snapshot.
type Report struct {
	SchemaVersion int       `json:"schema_version"`
	AgentVersion  string    `json:"agent_version"`
	VersionCode   int       `json:"version_code"`
	ServerID      string    `json:"server_id"`
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	CollectedAt   time.Time `json:"collected_at"`

	CPU       float64 `json:"cpu_percent"`
	MemTotal  uint64  `json:"memory_total_bytes"`
	MemUsed   uint64  `json:"memory_used_bytes"`
	DiskTotal uint64  `json:"disk_total_bytes"`
	DiskUsed  uint64  `json:"disk_used_bytes"`
	Load1     float64 `json:"load1"`

	Metrics metrics.Snapshot `json:"metrics"`
}

func loadConfig() Config {
	apiURL := os.Getenv("SERVER_API_URL")
	if apiURL == "" {
		apiURL = "https://dhibix-api.edgicode.com"
	}
	cfg := Config{
		API:           strings.TrimRight(apiURL, "/"),
		Token:         os.Getenv("AGENT_TOKEN"),
		ServerID:      os.Getenv("SERVER_ID"),
		ProcRoot:      os.Getenv("HOST_PROC"),
		HostRoot:      os.Getenv("HOST_ROOT"),
		IdentityFile:  identity.DefaultIdentityPath(),
		SpillFile:     buffer.DefaultSpillFile(),
		SpillMaxBytes: buffer.DefaultMaxDiskBytes,
		Interval:      15 * time.Second,
		BacklogSize:   240,
	}
	if v := os.Getenv("REPORT_INTERVAL"); v != "" {
		if d, e := time.ParseDuration(v); e == nil && d >= 5*time.Second {
			cfg.Interval = d
		} else {
			log.Printf("ignoring REPORT_INTERVAL=%q (minimum 5s)", v)
		}
	}
	if v := os.Getenv("BACKLOG_SIZE"); v != "" {
		if n, e := strconv.Atoi(v); e == nil && n >= 1 && n <= 10000 {
			cfg.BacklogSize = n
		} else {
			log.Printf("ignoring BACKLOG_SIZE=%q (1-10000)", v)
		}
	}
	if v := os.Getenv("SPILL_MAX_BYTES"); v != "" {
		if n, e := strconv.ParseInt(v, 10, 64); e == nil && n >= 1<<20 && n <= 100<<20 {
			cfg.SpillMaxBytes = n
		} else {
			log.Printf("ignoring SPILL_MAX_BYTES=%q (1 MiB - 100 MiB)", v)
		}
	}
	return cfg
}

func runEnroll(ctx context.Context, cfg Config, oneTimeToken string) error {
	facts := enrollment.CollectHostFacts()
	client := &http.Client{Timeout: 15 * time.Second}
	creds, err := enrollment.Enroll(ctx, client, cfg.API, oneTimeToken, facts)
	if err != nil {
		return err
	}
	if err := identity.Save(cfg.IdentityFile, creds); err != nil {
		return fmt.Errorf("persist identity credentials: %w", err)
	}
	log.Printf("enrollment succeeded for server %s; identity saved to %s (0600)", creds.ServerID, cfg.IdentityFile)
	return nil
}

func main() {
	enrollToken := flag.String("enroll", "", "exchange a one-time enrollment token for device credentials")
	identityFlag := flag.String("identity-file", "", "override identity credential file path (default "+identity.DefaultPath+")")
	spillFlag := flag.String("spill-file", "", "override telemetry disk spill file path (default "+buffer.DefaultSpillPath+")")
	flag.Parse()

	cfg := loadConfig()
	if v := strings.TrimSpace(*identityFlag); v != "" {
		cfg.IdentityFile = v
	}
	if v := strings.TrimSpace(*spillFlag); v != "" {
		cfg.SpillFile = v
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if tok := strings.TrimSpace(*enrollToken); tok != "" {
		if err := runEnroll(ctx, cfg, tok); err != nil {
			log.Fatalf("enrollment failed: %v", err)
		}
		return
	}

	creds, err := identity.Resolve(cfg.IdentityFile, cfg.ServerID, cfg.Token, cfg.API)
	if err != nil {
		log.Fatalf("agent credentials unavailable (pass -enroll <token> or set AGENT_TOKEN and SERVER_ID): %v", err)
	}
	cfg.ServerID = creds.ServerID
	cfg.Token = creds.AgentToken
	if os.Getenv("SERVER_API_URL") == "" && creds.APIURL != "" {
		cfg.API = creds.APIURL
	}

	if !strings.HasPrefix(cfg.API, "https://") && !strings.HasPrefix(cfg.API, "http://localhost") && !strings.HasPrefix(cfg.API, "http://127.0.0.1") {
		log.Printf("WARNING: SERVER_API_URL %s is not HTTPS; the agent token will travel unencrypted", cfg.API)
	}

	spillBuf, err := buffer.New(buffer.Config{
		SpillPath:      cfg.SpillFile,
		MemoryCapacity: cfg.BacklogSize,
		MaxDiskBytes:   cfg.SpillMaxBytes,
	})
	if err != nil {
		log.Fatalf("cannot initialize spill buffer (%s): %v", cfg.SpillFile, err)
	}

	log.Printf("edgicode-agent %s (build %d) starting for server %s", Version, VersionCode, cfg.ServerID)
	log.Printf("reporting to %s every %v", cfg.API, cfg.Interval)

	// Start the operations channel (file manager, jobs) alongside telemetry.
	opsRunner := newRunnerWithSpill(cfg, spillBuf)
	go opsRunner.Run(ctx)

	col := metrics.NewCollector(cfg.ProcRoot, cfg.HostRoot)
	client := &http.Client{Timeout: 10 * time.Second}

	backlog := NewBacklogWithSpill(spillBuf)
	deliver := func(r Report) error { return send(ctx, client, cfg, r) }
	deliverOp := func(id string, payload json.RawMessage) error {
		return opsRunner.DeliverQueuedReport(ctx, id, payload)
	}

	if recovered := backlog.Len(); recovered > 0 {
		log.Printf("recovered %d queued record(s) from %s; replaying before fresh telemetry", recovered, cfg.SpillFile)
		sent, err := backlog.FlushAll(deliver, deliverOp, flushPerTick)
		if err != nil {
			log.Printf("recovery replay paused (%d queued remaining): %v", backlog.Len(), err)
		} else if sent > 0 && logAt("info") {
			log.Printf("replayed %d recovered record(s)", sent)
		}
	}

	tick := func() {
		r := buildReport(cfg.ServerID, col.Collect())
		if logAt("warn") {
			for _, e := range r.Metrics.Errors {
				log.Printf("collection warning: %s", e)
			}
		}
		// Records are always delivered oldest-first (disk spill before memory) so
		// telemetry and operation reports stay in chronological FIFO order.
		backlog.Push(r)
		sent, err := backlog.FlushAll(deliver, deliverOp, flushPerTick)
		if err != nil {
			log.Printf("report failed (%d queued, %d dropped): %v", backlog.Len(), backlog.Dropped, err)
		} else if sent > 1 && logAt("info") {
			log.Printf("delivered %d queued reports", sent)
		}
	}

	tick() // immediate first report; CPU sampler primes its own baseline
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("shutting down cleanly")
			opsRunner.Wait(2 * time.Second)
			if err := backlog.Close(); err != nil {
				log.Printf("warning: flushing queue to disk failed: %v", err)
			} else if n := backlog.Len(); n > 0 {
				log.Printf("flushed %d queued record(s) to %s", n, cfg.SpillFile)
			}
			return
		case <-ticker.C:
			tick()
			if d := remoteInterval(); d > 0 && d != cfg.Interval {
				log.Printf("reporting interval changed to %v by the API", d)
				cfg.Interval = d
				ticker.Reset(d)
			}
		}
	}
}

func buildReport(id string, s metrics.Snapshot) Report {
	r := Report{
		SchemaVersion: SchemaVersion,
		AgentVersion:  Version,
		VersionCode:   VersionCode,
		ServerID:      id,
		Hostname:      s.System.Hostname,
		OS:            s.System.OS,
		CollectedAt:   s.CollectedAt,
		CPU:           s.CPU.UsagePercent,
		MemTotal:      s.Memory.TotalBytes,
		MemUsed:       s.Memory.UsedBytes,
		Load1:         s.System.Load1,
		Metrics:       s,
	}
	if r.OS == "" {
		r.OS = runtime.GOOS + "/" + runtime.GOARCH
	}
	if d, ok := s.RootDisk(); ok {
		r.DiskTotal, r.DiskUsed = d.TotalBytes, d.UsedBytes
	}
	return r
}

func send(ctx context.Context, c *http.Client, cfg Config, r Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.API+"/api/v1/agents/heartbeat", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Token", cfg.Token)
	req.Header.Set("X-Server-ID", cfg.ServerID)
	req.Header.Set("User-Agent", "edgicode-agent/"+Version)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		err := fmt.Errorf("API returned %s: %s", resp.Status, strings.TrimSpace(string(msg)))
		if !retryable(resp.StatusCode) {
			log.Printf("dropping report collected at %s: %v", r.CollectedAt.Format(time.RFC3339), err)
			return &permanentError{status: resp.StatusCode}
		}
		return err
	}
	applyRemoteSettings(resp.Body)
	return nil
}
