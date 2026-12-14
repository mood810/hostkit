// Package store persists structured telemetry and serves latest/historical
// metrics, rollups and retention.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/mood810/hostkit/server/go/internal/telemetry"
)

// Store wraps the database handle.
type Store struct {
	DB *sql.DB
	// backfilled is set after the first full-window rollup in this process.
	backfilled bool
}

// ErrNotFound is returned when the server or its data does not exist.
var ErrNotFound = errors.New("not found")

// AgentTokenHash returns the stored agent credential hash for a server.
func (s *Store) AgentTokenHash(ctx context.Context, serverID string) (string, error) {
	var h sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT agent_token_hash FROM servers WHERE id=$1`, serverID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !h.Valid) {
		return "", ErrNotFound
	}
	return h.String, err
}

// i64 converts counters for BIGINT columns, saturating instead of wrapping.
func i64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// failedSections returns the snapshot sections the agent could not collect,
// so they are stored as missing rather than as zeros.
func failedSections(errs []string) map[string]bool {
	out := map[string]bool{}
	for _, e := range errs {
		if i := strings.IndexByte(e, ':'); i > 0 {
			out[e[:i]] = true
		}
	}
	return out
}

// Ingest stores one validated snapshot. A sample with the same collected_at
// as an already stored one (agent retry) is ignored and inserted=false.
func (s *Store) Ingest(ctx context.Context, serverID, agentVersion string, snap telemetry.Snapshot, receivedAt time.Time) (inserted bool, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	sy := snap.System
	var boot *time.Time
	if sy.BootTime > 0 {
		b := time.Unix(sy.BootTime, 0).UTC()
		boot = &b
	}
	errsJSON, _ := json.Marshal(snap.Errors)
	if snap.Errors == nil {
		errsJSON = []byte("[]")
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO system_metrics(server_id,collected_at,received_at,load1,load5,load15,logical_cores,uptime_seconds,boot_time,net_rx_bytes_per_sec,net_tx_bytes_per_sec,net_rate_valid,collection_errors,net_totals_scope)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`,
		serverID, snap.CollectedAt, receivedAt, sy.Load1, sy.Load5, sy.Load15, sy.LogicalCores, i64(sy.UptimeSeconds), boot,
		snap.Network.RxBytesPerSec, snap.Network.TxBytesPerSec, snap.Network.RateValid, string(errsJSON), snap.Network.TotalsScope)
	if err != nil {
		return false, fmt.Errorf("system_metrics: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Duplicate sample; still refresh heartbeat freshness.
		_, err = tx.ExecContext(ctx, `UPDATE servers SET last_seen=GREATEST(COALESCE(last_seen,$2),$2) WHERE id=$1`, serverID, receivedAt)
		if err != nil {
			return false, err
		}
		return false, tx.Commit()
	}

	failed := failedSections(snap.Errors)
	if !failed["cpu"] {
		pc, _ := json.Marshal(snap.CPU.PerCore)
		if snap.CPU.PerCore == nil {
			pc = []byte("[]")
		}
		c := snap.CPU
		if _, err = tx.ExecContext(ctx, `INSERT INTO cpu_metrics(server_id,collected_at,usage_percent,cores,per_core_percent,user_percent,system_percent,iowait_percent,steal_percent) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			serverID, snap.CollectedAt, c.UsagePercent, c.Cores, string(pc), c.UserPercent, c.SystemPercent, c.IOWaitPercent, c.StealPercent); err != nil {
			return false, fmt.Errorf("cpu_metrics: %w", err)
		}
	}
	if !failed["memory"] && snap.Memory.TotalBytes > 0 {
		m := snap.Memory
		if _, err = tx.ExecContext(ctx, `INSERT INTO memory_metrics(server_id,collected_at,total_bytes,used_bytes,available_bytes,free_bytes,cached_bytes,buffers_bytes,used_percent) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			serverID, snap.CollectedAt, i64(m.TotalBytes), i64(m.UsedBytes), i64(m.AvailableBytes), i64(m.FreeBytes), i64(m.CachedBytes), i64(m.BuffersBytes), m.UsedPercent); err != nil {
			return false, fmt.Errorf("memory_metrics: %w", err)
		}
		sw := snap.Swap
		if _, err = tx.ExecContext(ctx, `INSERT INTO swap_metrics(server_id,collected_at,total_bytes,used_bytes,available_bytes,used_percent) VALUES($1,$2,$3,$4,$5,$6)`,
			serverID, snap.CollectedAt, i64(sw.TotalBytes), i64(sw.UsedBytes), i64(sw.AvailableBytes), sw.UsedPercent); err != nil {
			return false, fmt.Errorf("swap_metrics: %w", err)
		}
	}
	if !failed["disk"] {
		for _, d := range snap.Disks {
			if _, err = tx.ExecContext(ctx, `INSERT INTO disk_metrics(server_id,collected_at,mount_point,device,fs_type,total_bytes,used_bytes,available_bytes,used_percent) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				serverID, snap.CollectedAt, d.MountPoint, d.Device, d.FSType, i64(d.TotalBytes), i64(d.UsedBytes), i64(d.AvailableBytes), d.UsedPercent); err != nil {
				return false, fmt.Errorf("disk_metrics: %w", err)
			}
		}
	}
	if !failed["network"] {
		for _, it := range snap.Network.Interfaces {
			addrs, _ := json.Marshal(it.Addresses)
			if it.Addresses == nil {
				addrs = []byte("[]")
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO network_metrics(server_id,collected_at,interface,addresses,rx_bytes,tx_bytes,rx_packets,tx_packets,rx_errors,tx_errors,rx_bytes_per_sec,tx_bytes_per_sec,is_virtual,link_up,rx_packets_per_sec,tx_packets_per_sec) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
				serverID, snap.CollectedAt, it.Name, string(addrs), i64(it.RxBytes), i64(it.TxBytes), i64(it.RxPackets), i64(it.TxPackets), i64(it.RxErrors), i64(it.TxErrors), it.RxBytesPerSec, it.TxBytesPerSec,
				it.Virtual, it.Up, it.RxPacketsPerSec, it.TxPacketsPerSec); err != nil {
				return false, fmt.Errorf("network_metrics: %w", err)
			}
		}
	}

	full, err := json.Marshal(snap)
	if err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO server_latest_metrics(server_id,collected_at,received_at,agent_version,snapshot) VALUES($1,$2,$3,$4,$5)
ON CONFLICT (server_id) DO UPDATE SET collected_at=EXCLUDED.collected_at, received_at=EXCLUDED.received_at, agent_version=EXCLUDED.agent_version, snapshot=EXCLUDED.snapshot
WHERE server_latest_metrics.collected_at < EXCLUDED.collected_at`,
		serverID, snap.CollectedAt, receivedAt, agentVersion, string(full)); err != nil {
		return false, fmt.Errorf("server_latest_metrics: %w", err)
	}

	// Status is NOT taken from the agent: only last_seen is recorded and the
	// API derives online/stale/offline from its freshness.
	if _, err = tx.ExecContext(ctx, `UPDATE servers SET
 last_seen=GREATEST(COALESCE(last_seen,$2),$2),
 last_collected_at=GREATEST(COALESCE(last_collected_at,$3),$3),
 os=COALESCE(NULLIF($4,''),os), hostname=COALESCE(NULLIF($5,''),hostname),
 kernel=COALESCE(NULLIF($6,''),kernel), arch=COALESCE(NULLIF($7,''),arch),
 cpu_model=COALESCE(NULLIF($8,''),cpu_model),
 logical_cores=CASE WHEN $9::int>0 THEN $9::int ELSE logical_cores END,
 memory_total_bytes=CASE WHEN $10::bigint>0 THEN $10::bigint ELSE memory_total_bytes END,
 boot_time=COALESCE($11,boot_time), agent_version=COALESCE(NULLIF($12,''),agent_version)
 WHERE id=$1`,
		serverID, receivedAt, snap.CollectedAt, sy.OS, sy.Hostname, sy.Kernel, sy.Arch, sy.CPUModel, sy.LogicalCores, i64(snap.Memory.TotalBytes), boot, agentVersion); err != nil {
		return false, fmt.Errorf("servers: %w", err)
	}
	return true, tx.Commit()
}

// Latest is the newest stored snapshot.
type Latest struct {
	CollectedAt  time.Time          `json:"collected_at"`
	ReceivedAt   time.Time          `json:"received_at"`
	AgentVersion string             `json:"agent_version"`
	Snapshot     telemetry.Snapshot `json:"metrics"`
}

// LatestMetrics returns the newest snapshot for a server.
func (s *Store) LatestMetrics(ctx context.Context, serverID string) (Latest, error) {
	var l Latest
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT collected_at,received_at,agent_version,snapshot FROM server_latest_metrics WHERE server_id=$1`, serverID).
		Scan(&l.CollectedAt, &l.ReceivedAt, &l.AgentVersion, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return l, ErrNotFound
	}
	if err != nil {
		return l, err
	}
	return l, json.Unmarshal(raw, &l.Snapshot)
}

// Point is one history bucket. Nil fields mean no data in that bucket.
type Point struct {
	T        time.Time `json:"t"`
	Samples  int       `json:"samples"`
	CPUAvg   *float64  `json:"cpu_avg"`
	CPUMax   *float64  `json:"cpu_max"`
	MemAvg   *float64  `json:"memory_avg"`
	MemMax   *float64  `json:"memory_max"`
	SwapAvg  *float64  `json:"swap_avg"`
	SwapMax  *float64  `json:"swap_max"`
	DiskMax  *float64  `json:"disk_max"`
	RxAvg    *float64  `json:"rx_bytes_per_sec_avg"`
	RxMax    *float64  `json:"rx_bytes_per_sec_max"`
	TxAvg    *float64  `json:"tx_bytes_per_sec_avg"`
	TxMax    *float64  `json:"tx_bytes_per_sec_max"`
	Load1Avg *float64  `json:"load1_avg"`
	Load1Max *float64  `json:"load1_max"`
	// IOWait is NULL for buckets containing only pre-0.4 agent samples.
	IOWaitAvg *float64 `json:"iowait_avg"`
	IOWaitMax *float64 `json:"iowait_max"`
}

// DiskPoint is per-mount usage over time (raw ranges only).
type DiskPoint struct {
	T           time.Time `json:"t"`
	UsedPercent float64   `json:"used_percent"`
}

// History is the response of a historical query.
type History struct {
	From       time.Time              `json:"from"`
	To         time.Time              `json:"to"`
	StepSecond int64                  `json:"step_seconds"`
	Source     string                 `json:"source"`
	Points     []Point                `json:"points"`
	Disks      map[string][]DiskPoint `json:"disks"`
}

// rawJoin joins one row per sample across the category tables.
const rawJoin = `SELECT s.server_id, s.collected_at,
  c.usage_percent AS cpu, m.used_percent AS mem, sw.used_percent AS swap,
  (SELECT max(d.used_percent) FROM disk_metrics d WHERE d.server_id=s.server_id AND d.collected_at=s.collected_at) AS disk,
  CASE WHEN s.net_rate_valid THEN s.net_rx_bytes_per_sec END AS rx,
  CASE WHEN s.net_rate_valid THEN s.net_tx_bytes_per_sec END AS tx,
  s.load1, c.iowait_percent AS iowait
 FROM system_metrics s
 LEFT JOIN cpu_metrics c ON c.server_id=s.server_id AND c.collected_at=s.collected_at
 LEFT JOIN memory_metrics m ON m.server_id=s.server_id AND m.collected_at=s.collected_at
 LEFT JOIN swap_metrics sw ON sw.server_id=s.server_id AND sw.collected_at=s.collected_at`

const aggCols = `count(*), avg(cpu), max(cpu), avg(mem), max(mem), avg(swap), max(swap), max(disk), avg(rx), max(rx), avg(tx), max(tx), avg(load1), max(load1), avg(iowait), max(iowait)`

// HistoryMetrics returns bucketed history according to plan p.
func (s *Store) HistoryMetrics(ctx context.Context, serverID string, p Plan) (History, error) {
	h := History{From: p.From, To: p.To, StepSecond: int64(p.Step / time.Second), Points: []Point{}, Disks: map[string][]DiskPoint{}}
	step := fmt.Sprintf("%d seconds", int64(p.Step/time.Second))
	var q string
	if p.UseRollup {
		h.Source = "rollup_5m"
		q = `SELECT date_bin($2::interval, bucket, TIMESTAMPTZ '2000-01-01') AS t, sum(samples)::int,
  sum(cpu_avg*samples)/NULLIF(sum(samples) FILTER (WHERE cpu_avg IS NOT NULL),0), max(cpu_max),
  sum(mem_avg*samples)/NULLIF(sum(samples) FILTER (WHERE mem_avg IS NOT NULL),0), max(mem_max),
  sum(swap_avg*samples)/NULLIF(sum(samples) FILTER (WHERE swap_avg IS NOT NULL),0), max(swap_max),
  max(disk_max),
  sum(rx_avg*samples)/NULLIF(sum(samples) FILTER (WHERE rx_avg IS NOT NULL),0), max(rx_max),
  sum(tx_avg*samples)/NULLIF(sum(samples) FILTER (WHERE tx_avg IS NOT NULL),0), max(tx_max),
  sum(load1_avg*samples)/NULLIF(sum(samples) FILTER (WHERE load1_avg IS NOT NULL),0), max(load1_max),
  sum(iowait_avg*samples)/NULLIF(sum(samples) FILTER (WHERE iowait_avg IS NOT NULL),0), max(iowait_max)
 FROM metrics_rollup_5m WHERE server_id=$1 AND bucket >= $3 AND bucket < $4 GROUP BY 1 ORDER BY 1`
	} else {
		h.Source = "raw"
		q = `SELECT date_bin($2::interval, collected_at, TIMESTAMPTZ '2000-01-01') AS t, ` + aggCols + `
 FROM (` + rawJoin + ` WHERE s.server_id=$1 AND s.collected_at >= $3 AND s.collected_at < $4) x GROUP BY 1 ORDER BY 1`
	}
	rows, err := s.DB.QueryContext(ctx, q, serverID, step, p.From, p.To)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var pt Point
		var v [15]sql.NullFloat64
		dst := []any{&pt.T, &pt.Samples}
		for i := range v {
			dst = append(dst, &v[i])
		}
		if err := rows.Scan(dst...); err != nil {
			return h, err
		}
		f := func(n sql.NullFloat64) *float64 {
			if !n.Valid {
				return nil
			}
			r := math.Round(n.Float64*100) / 100
			return &r
		}
		pt.CPUAvg, pt.CPUMax, pt.MemAvg, pt.MemMax, pt.SwapAvg, pt.SwapMax, pt.DiskMax = f(v[0]), f(v[1]), f(v[2]), f(v[3]), f(v[4]), f(v[5]), f(v[6])
		pt.RxAvg, pt.RxMax, pt.TxAvg, pt.TxMax, pt.Load1Avg, pt.Load1Max = f(v[7]), f(v[8]), f(v[9]), f(v[10]), f(v[11]), f(v[12])
		pt.IOWaitAvg, pt.IOWaitMax = f(v[13]), f(v[14])
		h.Points = append(h.Points, pt)
	}
	if err := rows.Err(); err != nil {
		return h, err
	}
	if p.UseRollup {
		return h, nil
	}
	drows, err := s.DB.QueryContext(ctx, `SELECT mount_point, date_bin($2::interval, collected_at, TIMESTAMPTZ '2000-01-01') AS t, max(used_percent)
 FROM disk_metrics WHERE server_id=$1 AND collected_at >= $3 AND collected_at < $4 GROUP BY 1,2 ORDER BY 1,2`, serverID, step, p.From, p.To)
	if err != nil {
		return h, err
	}
	defer drows.Close()
	for drows.Next() {
		var mp string
		var dp DiskPoint
		if err := drows.Scan(&mp, &dp.T, &dp.UsedPercent); err != nil {
			return h, err
		}
		h.Disks[mp] = append(h.Disks[mp], dp)
	}
	return h, drows.Err()
}
