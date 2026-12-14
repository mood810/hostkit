package main

// End-to-end tests against a real PostgreSQL. They run only when
// TEST_DATABASE_URL is set, e.g.
//
//	TEST_DATABASE_URL=postgres://postgres@127.0.0.1:5432/hostkit?sslmode=disable go test ./...
//
// Each run creates and drops its own schema, so it never touches existing tables.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/mood810/hostkit/server/go/internal/config"
	"github.com/mood810/hostkit/server/go/internal/ratelimit"
	"github.com/mood810/hostkit/server/go/internal/store"
	"github.com/mood810/hostkit/server/go/migrations"
)

const testAdminToken = "test-admin-token-0123456789abcdef0123456789"

type itEnv struct {
	t   *testing.T
	db  *sql.DB
	api *API
	srv *httptest.Server
}

func newIntegration(t *testing.T) *itEnv {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	schema := fmt.Sprintf("it_%d", time.Now().UnixNano())
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); admin.Close() })

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	if _, err := migrations.Apply(ctx, db); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	// Re-applying must be a no-op.
	if again, err := migrations.Apply(ctx, db); err != nil || len(again) != 0 {
		t.Fatalf("migrations not idempotent: %v %v", again, err)
	}
	cfg := config.Defaults()
	a := &API{db: db, pepper: "pepper", store: &store.Store{DB: db}, cfg: cfg}
	a.adminToken, a.adminTokenHash = testAdminToken, a.hashToken(testAdminToken)
	a.ingestLimit = ratelimit.New(1, 50)
	a.authFailLimit = ratelimit.New(1, 50)
	srv := httptest.NewServer(a.routes())
	t.Cleanup(srv.Close)
	return &itEnv{t: t, db: db, api: a, srv: srv}
}

func (e *itEnv) do(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	e.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+"/api/v1"+path, rd)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out any
	_ = json.NewDecoder(res.Body).Decode(&out)
	m, _ := out.(map[string]any)
	if m == nil {
		m = map[string]any{"_": out}
	}
	return res.StatusCode, m
}

func adminHdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + testAdminToken}
}

func agentHdr(id, tok string) map[string]string {
	return map[string]string{"X-Agent-Token": tok, "X-Server-ID": id}
}

// heartbeat builds a schema-2 payload in the shape produced by agent 0.4.
func heartbeat(id string, at time.Time, cpu, iowait float64, rootUsed uint64) map[string]any {
	return map[string]any{
		"schema_version": 2, "agent_version": "0.4.0", "server_id": id, "hostname": "web1", "os": "Ubuntu 24.04 LTS",
		"collected_at": at,
		"metrics": map[string]any{
			"collected_at": at,
			"cpu":          map[string]any{"usage_percent": cpu, "user_percent": cpu - 5, "system_percent": 5, "iowait_percent": iowait, "steal_percent": 0, "idle_percent": 100 - cpu - iowait, "per_core_percent": []float64{cpu, cpu}, "cores": 2, "sample_seconds": 15},
			"memory":       map[string]any{"total_bytes": 8 << 30, "used_bytes": 2 << 30, "available_bytes": 6 << 30, "free_bytes": 1 << 30, "cached_bytes": 4 << 30, "buffers_bytes": 1 << 28, "used_percent": 25},
			"swap":         map[string]any{"total_bytes": 2 << 30, "used_bytes": 1 << 29, "available_bytes": 3 << 29, "used_percent": 25},
			"disks": []map[string]any{
				{"device": "/dev/sda1", "mount_point": "/", "fs_type": "ext4", "total_bytes": 100 << 30, "used_bytes": rootUsed, "available_bytes": (100 << 30) - rootUsed, "used_percent": float64(rootUsed) / float64(100<<30) * 100},
				{"device": "/dev/sdb1", "mount_point": "/data", "fs_type": "xfs", "total_bytes": 500 << 30, "used_bytes": 400 << 30, "available_bytes": 100 << 30, "used_percent": 80},
			},
			"network": map[string]any{
				"interfaces": []map[string]any{
					{"name": "eth0", "addresses": []string{"203.0.113.5/24", "10.0.0.5/8"}, "up": true, "virtual": false, "mtu": 1500, "rx_bytes": 1e9, "tx_bytes": 5e8, "rx_packets": 1e6, "tx_packets": 5e5, "rx_errors": 1, "tx_errors": 0, "rx_bytes_per_sec": 125000, "tx_bytes_per_sec": 62500, "rx_packets_per_sec": 100, "tx_packets_per_sec": 50},
					{"name": "docker0", "up": true, "virtual": true, "rx_bytes": 1e8, "tx_bytes": 1e8, "rx_bytes_per_sec": 9999, "tx_bytes_per_sec": 9999},
				},
				"rx_bytes_per_sec": 125000, "tx_bytes_per_sec": 62500, "rx_packets_per_sec": 100, "tx_packets_per_sec": 50,
				"totals_scope": "physical", "interval_seconds": 15, "rate_valid": true,
			},
			"system": map[string]any{"hostname": "web1", "os": "Ubuntu 24.04 LTS", "kernel": "6.8.0-45-generic", "arch": "amd64", "cpu_model": "AMD EPYC", "logical_cores": 2, "load1": 1.5, "load5": 1, "load15": 0.5, "uptime_seconds": 7200, "boot_time": at.Unix() - 7200},
		},
	}
}

func TestIntegrationTelemetryLifecycle(t *testing.T) {
	e := newIntegration(t)

	// Dashboard routes require the admin token when configured.
	if code, _ := e.do("GET", "/servers", nil, nil); code != 401 {
		t.Fatalf("unauthenticated list: want 401 got %d", code)
	}
	if code, _ := e.do("GET", "/servers", nil, map[string]string{"Authorization": "Bearer wrong"}); code != 401 {
		t.Fatalf("wrong admin token: want 401 got %d", code)
	}
	code, srv := e.do("POST", "/servers", map[string]string{"name": "web1", "kind": "web", "host": "203.0.113.5"}, adminHdr())
	if code != 201 {
		t.Fatalf("create server: %d %v", code, srv)
	}
	id := srv["id"].(string)
	if srv["status"] != "pending" {
		t.Fatalf("new server must be pending, got %v", srv["status"])
	}
	_, other := e.do("POST", "/servers", map[string]string{"name": "db1", "host": "203.0.113.6"}, adminHdr())
	otherID := other["id"].(string)

	if code, _ := e.do("POST", "/servers/00000000-0000-4000-8000-000000000000/enrollment-tokens", nil, adminHdr()); code != 404 {
		t.Fatalf("token for unknown server: want 404 got %d", code)
	}
	_, tk := e.do("POST", "/servers/"+id+"/enrollment-tokens", nil, adminHdr())
	tok := tk["token"].(string)
	_, tk2 := e.do("POST", "/servers/"+otherID+"/enrollment-tokens", nil, adminHdr())
	otherTok := tk2["token"].(string)

	now := time.Now().UTC().Truncate(time.Second)
	t0 := now.Add(-2 * time.Minute)

	// Authentication and ownership.
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, t0, 10, 1, 40<<30), agentHdr(id, "wrong")); code != 401 {
		t.Fatalf("bad token: want 401 got %d", code)
	}
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, t0, 10, 1, 40<<30), agentHdr(otherID, otherTok)); code != 401 {
		t.Fatalf("another server's credential must not report for this server: got %d", code)
	}
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, t0, 10, 1, 40<<30), map[string]string{"X-Agent-Token": otherTok}); code != 401 {
		t.Fatalf("body-only ownership mismatch: got %d", code)
	}
	if code, _ := e.do("POST", "/agents/heartbeat", "{", agentHdr("not-a-uuid", tok)); code != 401 {
		t.Fatalf("garbage id: got %d", code)
	}

	// Validation.
	bad := heartbeat(id, t0, 150, 1, 40<<30)
	code, body := e.do("POST", "/agents/heartbeat", bad, agentHdr(id, tok))
	if code != 422 || !strings.Contains(fmt.Sprint(body["problems"]), "cpu.usage_percent") {
		t.Fatalf("invalid cpu: want 422 got %d %v", code, body)
	}
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, now.Add(10*time.Minute), 10, 1, 40<<30), agentHdr(id, tok)); code != 422 {
		t.Fatalf("future timestamp: want 422 got %d", code)
	}

	// Ingest four samples 30s apart.
	for i, cpu := range []float64{10, 20, 30, 40} {
		at := t0.Add(time.Duration(i) * 30 * time.Second)
		code, body := e.do("POST", "/agents/heartbeat", heartbeat(id, at, cpu, float64(i), uint64(40+i)<<30), agentHdr(id, tok))
		if code != 202 || body["duplicate"] != false {
			t.Fatalf("ingest %d: %d %v", i, code, body)
		}
	}
	// Retried sample is accepted as duplicate, not double-stored.
	code, body = e.do("POST", "/agents/heartbeat", heartbeat(id, t0, 10, 0, 40<<30), agentHdr(id, tok))
	if code != 202 || body["duplicate"] != true {
		t.Fatalf("duplicate: %d %v", code, body)
	}
	var n int
	e.db.QueryRow(`SELECT count(*) FROM cpu_metrics WHERE server_id=$1`, id).Scan(&n)
	if n != 4 {
		t.Fatalf("want 4 cpu rows, got %d", n)
	}
	e.db.QueryRow(`SELECT count(*) FROM disk_metrics WHERE server_id=$1`, id).Scan(&n)
	if n != 8 {
		t.Fatalf("want 8 disk rows (2 mounts x 4), got %d", n)
	}
	var virt bool
	var iow sql.NullFloat64
	e.db.QueryRow(`SELECT is_virtual FROM network_metrics WHERE server_id=$1 AND interface='docker0' LIMIT 1`, id).Scan(&virt)
	e.db.QueryRow(`SELECT iowait_percent FROM cpu_metrics WHERE server_id=$1 ORDER BY collected_at DESC LIMIT 1`, id).Scan(&iow)
	if !virt || !iow.Valid || iow.Float64 != 3 {
		t.Fatalf("v3 columns not stored: virtual=%v iowait=%v", virt, iow)
	}

	// Latest.
	code, latest := e.do("GET", "/servers/"+id+"/metrics/latest", nil, adminHdr())
	if code != 200 || latest["status"] != "online" || latest["stale"] != false || latest["cpu_percent"] != 40.0 {
		t.Fatalf("latest: %d %v", code, latest)
	}
	m := latest["metrics"].(map[string]any)
	if m["cpu"].(map[string]any)["iowait_percent"] != 3.0 || len(m["disks"].([]any)) != 2 {
		t.Fatalf("latest snapshot incomplete: %v", m)
	}
	if latest["disk_total_bytes"] != float64(100<<30) {
		t.Fatalf("legacy disk fields: %v", latest["disk_total_bytes"])
	}

	// History.
	code, hist := e.do("GET", "/servers/"+id+"/metrics/history?range=15m", nil, adminHdr())
	if code != 200 || hist["source"] != "raw" {
		t.Fatalf("history: %d %v", code, hist)
	}
	pts := hist["points"].([]any)
	if len(pts) != 4 {
		t.Fatalf("want 4 history points, got %d", len(pts))
	}
	last := pts[3].(map[string]any)
	if last["cpu_avg"] != 40.0 || last["iowait_avg"] != 3.0 || last["rx_bytes_per_sec_avg"] != 125000.0 || last["disk_max"] != 80.0 {
		t.Fatalf("history point wrong: %v", last)
	}
	if d := hist["disks"].(map[string]any); len(d) != 2 {
		t.Fatalf("per-mount disk history: %v", d)
	}
	if code, _ := e.do("GET", "/servers/"+id+"/metrics/history?range=1y", nil, adminHdr()); code != 400 {
		t.Fatalf("bad range: want 400 got %d", code)
	}

	// Status is derived from heartbeat freshness, never from the agent.
	setSeen := func(ago time.Duration) {
		if _, err := e.db.Exec(`UPDATE servers SET last_seen=$2 WHERE id=$1`, id, time.Now().Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	for ago, want := range map[time.Duration]string{30 * time.Second: "online", 2 * time.Minute: "stale", 6 * time.Minute: "offline"} {
		setSeen(ago)
		if _, st := e.do("GET", "/servers/"+id+"/status", nil, adminHdr()); st["status"] != want {
			t.Fatalf("last_seen %v ago: want %s got %v", ago, want, st["status"])
		}
	}
	// Persisted status column follows via maintenance.
	if _, err := e.api.store.RunMaintenance(context.Background(), e.api.cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	var stored string
	e.db.QueryRow(`SELECT status FROM servers WHERE id=$1`, id).Scan(&stored)
	if stored != "offline" {
		t.Fatalf("maintenance status: %s", stored)
	}

	// Revocation stops the agent immediately.
	if code, _ := e.do("DELETE", "/servers/"+id+"/agent-token", nil, adminHdr()); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, now, 10, 1, 40<<30), agentHdr(id, tok)); code != 401 {
		t.Fatalf("revoked token must be rejected, got %d", code)
	}
	_, cred := e.do("GET", "/servers/"+id+"/agent-token", nil, adminHdr())
	if cred["configured"] != false || cred["revoked_at"] == nil {
		t.Fatalf("credential state: %v", cred)
	}
	// A revoked credential is reported as an agent disconnect, both live and
	// in the persisted column after maintenance.
	if _, st := e.do("GET", "/servers/"+id+"/status", nil, adminHdr()); st["status"] != "disconnected" || st["agent_disconnected"] != true {
		t.Fatalf("revoked server status: %v", st)
	}
	if _, srv := e.do("GET", "/servers/"+id, nil, adminHdr()); srv["status"] != "disconnected" {
		t.Fatalf("revoked server detail status: %v", srv["status"])
	}
	if _, err := e.api.store.RunMaintenance(context.Background(), e.api.cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.db.QueryRow(`SELECT status FROM servers WHERE id=$1`, id).Scan(&stored)
	if stored != "disconnected" {
		t.Fatalf("maintenance status after revoke: %s", stored)
	}
	e.db.QueryRow(`SELECT count(*) FROM audit_events WHERE server_id=$1`, id).Scan(&n)
	if n != 2 {
		t.Fatalf("want issue+revoke audit events, got %d", n)
	}
}

func TestIntegrationRetentionAndRollups(t *testing.T) {
	e := newIntegration(t)
	_, srv := e.do("POST", "/servers", map[string]string{"name": "old", "host": "h"}, adminHdr())
	id := srv["id"].(string)
	_, tk := e.do("POST", "/servers/"+id+"/enrollment-tokens", nil, adminHdr())
	tok := tk["token"].(string)

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		at := now.Add(-time.Duration(20+i) * time.Minute)
		if code, b := e.do("POST", "/agents/heartbeat", heartbeat(id, at, float64(10*(i+1)), 2, 40<<30), agentHdr(id, tok)); code != 202 {
			t.Fatalf("ingest: %d %v", code, b)
		}
	}
	// Age one sample beyond raw retention by rewriting its timestamp in every table.
	old := now.Add(-e.api.cfg.RawRetention - time.Hour)
	target := now.Add(-22 * time.Minute).Truncate(time.Millisecond)
	for _, tbl := range []string{"system_metrics", "cpu_metrics", "memory_metrics", "swap_metrics", "disk_metrics", "network_metrics"} {
		if _, err := e.db.Exec(`UPDATE `+tbl+` SET collected_at=$3 WHERE server_id=$1 AND collected_at=$2`, id, target, old); err != nil {
			t.Fatal(err)
		}
	}
	// And one rollup row beyond rollup retention.
	if _, err := e.db.Exec(`INSERT INTO metrics_rollup_5m(server_id,bucket,samples,cpu_avg) VALUES($1,$2,1,5)`, id, now.Add(-e.api.cfg.RollupRetention-time.Hour)); err != nil {
		t.Fatal(err)
	}

	res, err := e.api.store.RunMaintenance(context.Background(), e.api.cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted["cpu_metrics"] != 1 || res.Deleted["disk_metrics"] != 2 || res.Deleted["network_metrics"] != 2 || res.Deleted["metrics_rollup_5m"] != 1 {
		t.Fatalf("retention deleted wrong rows: %v", res.Deleted)
	}
	var rollRows, samples int
	var iow sql.NullFloat64
	e.db.QueryRow(`SELECT count(*), COALESCE(sum(samples),0), max(iowait_max) FROM metrics_rollup_5m WHERE server_id=$1`, id).Scan(&rollRows, &samples, &iow)
	if samples != 2 || !iow.Valid || iow.Float64 != 2 {
		t.Fatalf("rollups should cover the 2 remaining samples with iowait: rows=%d samples=%d iowait=%v", rollRows, samples, iow)
	}

	// A 30-day range starts before raw retention, so it is served from rollups.
	code, hist := e.do("GET", "/servers/"+id+"/metrics/history?range=30d", nil, adminHdr())
	if code != 200 || hist["source"] != "rollup_5m" || len(hist["points"].([]any)) == 0 {
		t.Fatalf("30d history: %d %v", code, hist)
	}
}

func TestIntegrationIngestRateLimit(t *testing.T) {
	e := newIntegration(t)
	e.api.ingestLimit = ratelimit.New(0.001, 2)
	_, srv := e.do("POST", "/servers", map[string]string{"name": "rl", "host": "h"}, adminHdr())
	id := srv["id"].(string)
	_, tk := e.do("POST", "/servers/"+id+"/enrollment-tokens", nil, adminHdr())
	tok := tk["token"].(string)
	now := time.Now().UTC()
	for i := 0; i < 2; i++ {
		if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, now.Add(-time.Duration(i)*time.Second), 5, 0, 1<<30), agentHdr(id, tok)); code != 202 {
			t.Fatalf("burst %d: %d", i, code)
		}
	}
	if code, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, now.Add(-3*time.Second), 5, 0, 1<<30), agentHdr(id, tok)); code != 429 {
		t.Fatalf("over budget: want 429 got %d", code)
	}

	// Failed authentications are limited per client IP.
	e.api.authFailLimit = ratelimit.New(0.001, 3)
	codes := []int{}
	for i := 0; i < 5; i++ {
		c, _ := e.do("POST", "/agents/heartbeat", heartbeat(id, now, 5, 0, 1<<30), agentHdr(id, "guess"))
		codes = append(codes, c)
	}
	if fmt.Sprint(codes) != "[401 401 401 429 429]" {
		t.Fatalf("auth failure limiting: %v", codes)
	}
}
