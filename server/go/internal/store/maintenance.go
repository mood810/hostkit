package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/mood810/hostkit/server/go/internal/config"
	"github.com/mood810/hostkit/server/go/internal/status"
)

// maintenanceLock ensures only one API replica or worker runs maintenance.
const maintenanceLock = 7_420_012

// RawTables are pruned after RawRetention.
var RawTables = []string{"system_metrics", "cpu_metrics", "memory_metrics", "swap_metrics", "disk_metrics", "network_metrics", "metrics"}

// MaintenanceResult summarises one run.
type MaintenanceResult struct {
	Skipped       bool
	RollupBuckets int64
	Deleted       map[string]int64
	StatusUpdated int64
}

// RunMaintenance computes rollups, applies retention and refreshes the stored
// status column from heartbeat freshness. Safe to call from several processes.
func (s *Store) RunMaintenance(ctx context.Context, cfg config.Monitoring, now time.Time) (MaintenanceResult, error) {
	res := MaintenanceResult{Deleted: map[string]int64{}}
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return res, err
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, maintenanceLock).Scan(&got); err != nil {
		return res, err
	}
	if !got {
		res.Skipped = true
		return res, nil
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, maintenanceLock)

	// Recompute the last two hours of 5-minute buckets, including the current
	// partial bucket (idempotent upsert, also catches late-arriving samples).
	// The first run in each process backfills the whole raw-retention window
	// so rollups survive downtime of the maintenance job.
	to := now.UTC()
	from := to.Truncate(RollupStep).Add(-2 * time.Hour)
	if !s.backfilled {
		from = to.Add(-cfg.RawRetention).Truncate(RollupStep)
	}
	if res.RollupBuckets, err = rollup(ctx, conn, from, to); err != nil {
		return res, fmt.Errorf("rollup: %w", err)
	}
	s.backfilled = true

	rawCut := now.Add(-cfg.RawRetention)
	for _, t := range RawTables {
		n, err := deleteBatched(ctx, conn, t, "collected_at", rawCut)
		if err != nil {
			return res, fmt.Errorf("retention %s: %w", t, err)
		}
		res.Deleted[t] = n
	}
	n, err := deleteBatched(ctx, conn, "metrics_rollup_5m", "bucket", now.Add(-cfg.RollupRetention))
	if err != nil {
		return res, fmt.Errorf("retention rollup: %w", err)
	}
	res.Deleted["metrics_rollup_5m"] = n

	// Persist derived status for consumers that read the column directly.
	r, err := conn.ExecContext(ctx, `UPDATE servers SET status = CASE
   WHEN agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL THEN $7
   WHEN last_seen IS NULL THEN $1
   WHEN last_seen >= $4::timestamptz - $5::interval THEN $2
   WHEN last_seen >= $4::timestamptz - $6::interval THEN $3
   ELSE 'offline' END
 WHERE status IS DISTINCT FROM (CASE
   WHEN agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL THEN $7
   WHEN last_seen IS NULL THEN $1
   WHEN last_seen >= $4::timestamptz - $5::interval THEN $2
   WHEN last_seen >= $4::timestamptz - $6::interval THEN $3
   ELSE 'offline' END)`,
		status.Pending, status.Online, status.Stale, now, interval(cfg.OnlineWindow), interval(cfg.OfflineAfter), status.Disconnected)
	if err != nil {
		return res, fmt.Errorf("status: %w", err)
	}
	res.StatusUpdated, _ = r.RowsAffected()
	return res, nil
}

// RetentionBatch bounds rows removed per DELETE so retention never holds
// long locks or produces huge WAL bursts on large tables.
const RetentionBatch = 20000

// deleteBatched removes rows older than cut in batches. table and col are
// package constants, never user input.
func deleteBatched(ctx context.Context, conn *sql.Conn, table, col string, cut time.Time) (int64, error) {
	var total int64
	for {
		r, err := conn.ExecContext(ctx, `DELETE FROM `+table+` WHERE ctid = ANY(ARRAY(SELECT ctid FROM `+table+` WHERE `+col+` < $1 LIMIT $2))`, cut, RetentionBatch)
		if err != nil {
			return total, err
		}
		n, _ := r.RowsAffected()
		total += n
		if n < RetentionBatch {
			return total, nil
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

func interval(d time.Duration) string { return fmt.Sprintf("%d milliseconds", d.Milliseconds()) }

// Rollup aggregates raw samples in [from, to) into metrics_rollup_5m.
func (s *Store) Rollup(ctx context.Context, from, to time.Time) (int64, error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return rollup(ctx, conn, from, to)
}

func rollup(ctx context.Context, conn *sql.Conn, from, to time.Time) (int64, error) {
	r, err := conn.ExecContext(ctx, `INSERT INTO metrics_rollup_5m(server_id,bucket,samples,cpu_avg,cpu_max,mem_avg,mem_max,swap_avg,swap_max,disk_max,rx_avg,rx_max,tx_avg,tx_max,load1_avg,load1_max,iowait_avg,iowait_max)
SELECT server_id, date_bin('5 minutes', collected_at, TIMESTAMPTZ '2000-01-01'), `+aggCols+`
 FROM (`+rawJoin+` WHERE s.collected_at >= $1 AND s.collected_at < $2) x
 GROUP BY 1,2
ON CONFLICT (server_id,bucket) DO UPDATE SET samples=EXCLUDED.samples,
 cpu_avg=EXCLUDED.cpu_avg, cpu_max=EXCLUDED.cpu_max, mem_avg=EXCLUDED.mem_avg, mem_max=EXCLUDED.mem_max,
 swap_avg=EXCLUDED.swap_avg, swap_max=EXCLUDED.swap_max, disk_max=EXCLUDED.disk_max,
 rx_avg=EXCLUDED.rx_avg, rx_max=EXCLUDED.rx_max, tx_avg=EXCLUDED.tx_avg, tx_max=EXCLUDED.tx_max,
 load1_avg=EXCLUDED.load1_avg, load1_max=EXCLUDED.load1_max,
 iowait_avg=EXCLUDED.iowait_avg, iowait_max=EXCLUDED.iowait_max`, from, to)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}
