import tls from 'node:tls';
import { withTransaction } from '../db/pool.js';
import { newUuid, ServerStatus } from '../utils/crypto.js';
import { createOperationRow } from '../utils/storeHelpers.js';
import { buildLatestPayload } from '../utils/storeHelpers.js';
import { computeOccurrences, expandMaintenanceStep } from '../routes/maintenance.js';
import { sendGlobalNotification, sendServerChannelNotification } from '../routes/alertsAndSettings.js';

const MAINTENANCE_LOCK_ID = 7420012;
const BACKUP_LOCK_ID = 7420013;
const RETENTION_BATCH = 20000;
const RAW_TABLES = [
  'system_metrics',
  'cpu_metrics',
  'memory_metrics',
  'swap_metrics',
  'disk_metrics',
  'network_metrics',
  'metrics',
];

const AGG_COLS = `count(*)::int,
  avg(cpu), max(cpu),
  avg(mem), max(mem),
  avg(swap), max(swap),
  max(disk),
  avg(rx), max(rx),
  avg(tx), max(tx),
  avg(load1), max(load1),
  avg(iowait), max(iowait)`;

const RAW_JOIN = `SELECT s.server_id, s.collected_at,
  c.usage_percent AS cpu,
  CASE WHEN m.total_bytes > 0 THEN m.used_bytes::double precision / m.total_bytes * 100 END AS mem,
  CASE WHEN sw.total_bytes > 0 THEN sw.used_bytes::double precision / sw.total_bytes * 100 END AS swap,
  (SELECT max(d.used_percent) FROM disk_metrics d WHERE d.server_id = s.server_id AND d.collected_at = s.collected_at) AS disk,
  n.rx_bytes_per_sec AS rx,
  n.tx_bytes_per_sec AS tx,
  s.load_1m AS load1,
  c.iowait_percent AS iowait
FROM system_metrics s
LEFT JOIN cpu_metrics c ON c.server_id = s.server_id AND c.collected_at = s.collected_at
LEFT JOIN memory_metrics m ON m.server_id = s.server_id AND m.collected_at = s.collected_at
LEFT JOIN swap_metrics sw ON sw.server_id = s.server_id AND sw.collected_at = s.collected_at
LEFT JOIN network_metrics n ON n.server_id = s.server_id AND n.collected_at = s.collected_at`;

let backfilled = false;

async function deleteBatched(client, table, col, cut) {
  let total = 0;
  for (;;) {
    const { rowCount } = await client.query(
      `DELETE FROM ${table}
       WHERE ctid = ANY(ARRAY(SELECT ctid FROM ${table} WHERE ${col} < $1 LIMIT $2))`,
      [cut, RETENTION_BATCH]
    );
    total += rowCount || 0;
    if ((rowCount || 0) < RETENTION_BATCH) break;
  }
  return total;
}

export async function runTelemetryMaintenance(pool, cfg, now = new Date()) {
  const client = await pool.connect();
  const result = {
    skipped: false,
    rollup_buckets: 0,
    deleted: {},
    status_updated: 0,
  };

  try {
    const lockRes = await client.query('SELECT pg_try_advisory_lock($1) AS got', [
      MAINTENANCE_LOCK_ID,
    ]);
    if (!lockRes.rows[0]?.got) {
      result.skipped = true;
      return result;
    }

    try {
      const to = now;
      const fiveMin = 5 * 60 * 1000;
      const lookbackMs = backfilled ? 2 * 60 * 60 * 1000 : cfg.rawRetentionMs;
      const from = new Date(Math.floor((to.getTime() - lookbackMs) / fiveMin) * fiveMin);

      const rollupRes = await client.query(
        `INSERT INTO metrics_rollup_5m(
           server_id, bucket, samples,
           cpu_avg, cpu_max, mem_avg, mem_max, swap_avg, swap_max,
           disk_max, rx_avg, rx_max, tx_avg, tx_max,
           load1_avg, load1_max, iowait_avg, iowait_max
         )
         SELECT server_id, date_bin('5 minutes', collected_at, TIMESTAMPTZ '2000-01-01'), ${AGG_COLS}
         FROM (${RAW_JOIN} WHERE s.collected_at >= $1 AND s.collected_at < $2) x
         GROUP BY 1, 2
         ON CONFLICT (server_id, bucket) DO UPDATE SET
           samples = EXCLUDED.samples,
           cpu_avg = EXCLUDED.cpu_avg, cpu_max = EXCLUDED.cpu_max,
           mem_avg = EXCLUDED.mem_avg, mem_max = EXCLUDED.mem_max,
           swap_avg = EXCLUDED.swap_avg, swap_max = EXCLUDED.swap_max,
           disk_max = EXCLUDED.disk_max,
           rx_avg = EXCLUDED.rx_avg, rx_max = EXCLUDED.rx_max,
           tx_avg = EXCLUDED.tx_avg, tx_max = EXCLUDED.tx_max,
           load1_avg = EXCLUDED.load1_avg, load1_max = EXCLUDED.load1_max,
           iowait_avg = EXCLUDED.iowait_avg, iowait_max = EXCLUDED.iowait_max`,
        [from, to]
      );
      result.rollup_buckets = rollupRes.rowCount || 0;
      backfilled = true;

      const rawCut = new Date(now.getTime() - cfg.rawRetentionMs);
      for (const table of RAW_TABLES) {
        result.deleted[table] = await deleteBatched(client, table, 'collected_at', rawCut);
      }

      const rollupCut = new Date(now.getTime() - cfg.rollupRetentionMs);
      result.deleted.metrics_rollup_5m = await deleteBatched(
        client,
        'metrics_rollup_5m',
        'bucket',
        rollupCut
      );

      await client
        .query('DELETE FROM user_sessions WHERE expires_at <= now()')
        .catch(() => {});
      await client
        .query("DELETE FROM terminal_tickets WHERE expires_at < now() - interval '1 hour'")
        .catch(() => {});

      const onlineInt = `${cfg.onlineWindowMs} milliseconds`;
      const offlineInt = `${cfg.offlineAfterMs} milliseconds`;
      const statusRes = await client.query(
        `UPDATE servers
         SET status = CASE
           WHEN agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL THEN $7
           WHEN last_seen IS NULL THEN $1
           WHEN last_seen >= $4::timestamptz - $5::interval THEN $2
           WHEN last_seen >= $4::timestamptz - $6::interval THEN $3
           ELSE $8
         END
         WHERE status IS DISTINCT FROM (CASE
           WHEN agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL THEN $7
           WHEN last_seen IS NULL THEN $1
           WHEN last_seen >= $4::timestamptz - $5::interval THEN $2
           WHEN last_seen >= $4::timestamptz - $6::interval THEN $3
           ELSE $8
         END)`,
        [
          ServerStatus.PENDING,
          ServerStatus.ONLINE,
          ServerStatus.STALE,
          now,
          onlineInt,
          offlineInt,
          ServerStatus.DISCONNECTED,
          ServerStatus.OFFLINE,
        ]
      );
      result.status_updated = statusRes.rowCount || 0;
    } finally {
      await client.query('SELECT pg_advisory_unlock($1)', [MAINTENANCE_LOCK_ID]).catch(() => {});
    }
  } finally {
    client.release();
  }

  return result;
}

export async function expireOperations(pool, now = new Date()) {
  const { rowCount } = await pool.query(
    `WITH expired AS (
       UPDATE operation_jobs
       SET status = 'timed_out',
           completed_at = $1,
           updated_at = $1,
           error = CASE
             WHEN status = 'queued' THEN 'the agent did not pick up the operation before the queue deadline'
             ELSE 'no final result from the agent before the execution deadline'
           END
       WHERE status IN ('queued', 'pending', 'running') AND deadline_at < $1
       RETURNING id, server_id, type, error
     ),
     ev AS (
       INSERT INTO operation_events(operation_id, created_at, kind, status, message, actor)
       SELECT id, $1, 'status', 'timed_out', error, 'system' FROM expired
     )
     INSERT INTO audit_events(actor, action, server_id, metadata)
     SELECT 'system', 'operation.timed_out', server_id,
            jsonb_build_object('operation_id', id, 'type', type, 'error', error)
     FROM expired`,
    [now]
  );
  return rowCount || 0;
}

const REBOOT_TIMEOUT_MS = 20 * 60 * 1000;

export function advanceRebootEvent(e, live, opStatus, now = new Date()) {
  const next = { ...e };
  const intervalMs = Math.max(15000, (Number(live.interval_seconds) || 15) * 1000);
  const start = next.scheduled_for ? new Date(next.scheduled_for) : new Date(next.created_at);

  if (
    (opStatus === 'failed' || opStatus === 'timed_out' || opStatus === 'cancelled') &&
    !next.offline_at
  ) {
    next.status = 'failed';
    next.phase = 'failed';
    next.message = `agent reported the power command ${opStatus}`;
    next.completed_at = now;
    return { event: next, changed: true };
  }

  if (next.status === 'pending' && opStatus === 'succeeded') {
    next.status = 'rebooting';
    if (next.scheduled_for && now.getTime() < new Date(next.scheduled_for).getTime()) {
      next.phase = 'scheduled';
      next.message = 'scheduled; waiting for the scheduled time';
    } else {
      next.phase = 'disconnecting';
      next.message = 'command accepted; waiting for the server to go offline';
    }
  }

  const lastSeenMs = live.last_seen ? new Date(live.last_seen).getTime() : null;
  const silent = !lastSeenMs || now.getTime() - lastSeenMs > 3 * intervalMs;
  const bootAfter = live.boot_time ? new Date(live.boot_time) : null;
  const bootBefore = next.boot_time_before ? new Date(next.boot_time_before) : null;
  const newBoot = Boolean(
    bootAfter && (!bootBefore || bootAfter.getTime() > bootBefore.getTime() + 5000)
  );

  if (
    next.status === 'rebooting' &&
    !next.offline_at &&
    (silent || newBoot) &&
    now.getTime() >= start.getTime()
  ) {
    next.offline_at = now;
    if (next.type === 'shutdown') {
      next.status = 'completed';
      next.phase = 'powered_off';
      next.message = 'server stopped reporting after shutdown';
      next.completed_at = now;
      return { event: next, changed: true };
    }
    next.phase = 'offline';
    next.message = 'server is offline; waiting for it to come back';
  }

  if (
    next.type === 'reboot' &&
    next.offline_at &&
    newBoot &&
    lastSeenMs &&
    lastSeenMs > new Date(next.offline_at).getTime()
  ) {
    if (!next.reconnected_at) {
      next.reconnected_at = now;
      next.boot_time_after = bootAfter;
      next.status = 'verifying';
      next.phase = 'reconnected';
      next.message = 'agent reconnected with a new boot time; verifying health';
    } else if (
      now.getTime() - new Date(next.reconnected_at).getTime() >= intervalMs &&
      now.getTime() - lastSeenMs <= 2 * intervalMs
    ) {
      next.status = 'completed';
      next.phase = 'healthy';
      next.message = 'reboot verified: new boot time and fresh heartbeats';
      next.completed_at = now;
    }
  }

  if (!next.completed_at && now.getTime() - start.getTime() > REBOOT_TIMEOUT_MS) {
    next.status = 'failed';
    next.phase = 'failed';
    next.completed_at = now;
    next.message =
      next.type === 'shutdown'
        ? 'server kept reporting after the shutdown deadline'
        : 'server did not complete the reboot within 20 minutes';
  }

  const changed = next.status !== e.status || next.phase !== e.phase;
  return { event: next, changed };
}

export async function trackRebootsTick(pool) {
  const { rows: events } = await pool.query(
    `SELECT * FROM server_reboot_events WHERE completed_at IS NULL ORDER BY created_at ASC LIMIT 100`
  );
  const now = new Date();
  for (const ev of events) {
    const liveRes = await pool.query(
      `SELECT last_seen,
              COALESCE(telemetry_interval_seconds, 15) AS interval_seconds,
              (SELECT boot_time FROM system_metrics WHERE server_id = $1 ORDER BY collected_at DESC LIMIT 1) AS boot_time
       FROM servers WHERE id = $1`,
      [ev.server_id]
    );
    if (liveRes.rows.length === 0) continue;
    const live = liveRes.rows[0];
    const opRes = await pool.query(
      `SELECT status FROM operation_jobs
       WHERE server_id = $1 AND type = $2 AND created_at >= $3
       ORDER BY created_at DESC LIMIT 1`,
      [ev.server_id, `system.${ev.type}`, new Date(new Date(ev.created_at).getTime() - 1000)]
    );
    const opStatus = opRes.rows[0]?.status || '';
    const { event: next, changed } = advanceRebootEvent(ev, live, opStatus, now);
    if (!changed) continue;
    await pool.query(
      `UPDATE server_reboot_events
       SET status = $2, phase = $3, message = $4, boot_time_after = $5,
           offline_at = $6, reconnected_at = $7, completed_at = $8, updated_at = now()
       WHERE id = $1`,
      [
        next.id,
        next.status,
        next.phase,
        next.message,
        next.boot_time_after || null,
        next.offline_at || null,
        next.reconnected_at || null,
        next.completed_at || null,
      ]
    );
  }
}

export async function maintenanceEngineTick(pool, now = new Date()) {
  const { rows: windows } = await pool.query(
    `SELECT * FROM maintenance_windows WHERE status = 'scheduled'`
  );
  for (const w of windows) {
    const leadMs = (Number(w.notify_before_minutes) || 0) * 60 * 1000;
    const from = new Date(now.getTime() - 60 * 1000);
    const to = new Date(now.getTime() + leadMs + 60 * 1000);
    const occs = computeOccurrences(w, from, to, 3);
    for (const o of occs) {
      if (leadMs > 0 && now < o.start && now.getTime() >= o.start.getTime() - leadMs) {
        await pool
          .query(
            `INSERT INTO maintenance_notifications(id, window_id, occurrence_start, kind, title, message, recipients)
             VALUES($1, $2, $3, 'reminder', $4, $5, $6::text[])
             ON CONFLICT DO NOTHING`,
            [
              newUuid(),
              w.id,
              o.start,
              `Upcoming maintenance: ${w.title}`,
              `Starts at ${o.start.toISOString()}`,
              w.responsible || [],
            ]
          )
          .catch(() => {});
      }
      if (now >= o.start && now < o.end) {
        await startMaintenanceRun(pool, w, o, now);
      }
    }
  }

  const { rows: runs } = await pool.query(
    `SELECT * FROM maintenance_runs WHERE status = 'running' ORDER BY started_at ASC LIMIT 200`
  );
  for (const run of runs) {
    await advanceMaintenanceRun(pool, run, now);
  }
}

async function startMaintenanceRun(pool, w, occ, now) {
  const existing = await pool.query(
    `SELECT id FROM maintenance_runs WHERE window_id = $1 AND occurrence_start = $2 LIMIT 1`,
    [w.id, occ.start]
  );
  if (existing.rows.length > 0) return;

  const targetsSet = new Set(w.server_ids || []);
  if ((w.group_ids || []).length > 0) {
    const gm = await pool.query(
      `SELECT server_id FROM server_group_members WHERE group_id = ANY($1::uuid[])`,
      [w.group_ids]
    );
    for (const r of gm.rows) targetsSet.add(r.server_id);
  }
  const targets = [...targetsSet];
  const steps = Array.isArray(w.steps) ? w.steps : [];
  const planned = [];
  for (const sid of targets) {
    for (const s of steps) {
      const acts = expandMaintenanceStep(s, w.title);
      for (const act of acts) {
        planned.push({
          server_id: sid,
          kind: act.verify ? `${s.kind}:verify` : s.kind,
          label: act.label,
          operation_type: act.type,
          params: act.params || {},
        });
      }
    }
  }

  const runId = newUuid();
  try {
    await withTransaction(pool, async (client) => {
      await client.query(
        `INSERT INTO maintenance_runs(id, window_id, occurrence_start, occurrence_end, status, server_ids, suppress_alerts, message)
         VALUES($1, $2, $3, $4, 'running', $5::uuid[], $6, $7)`,
        [
          runId,
          w.id,
          occ.start,
          occ.end,
          targets,
          Boolean(w.suppress_alerts),
          planned.length === 0 ? 'no servers matched' : '',
        ]
      );
      for (let i = 0; i < planned.length; i++) {
        const p = planned[i];
        await client.query(
          `INSERT INTO maintenance_run_steps(id, run_id, server_id, step_index, kind, label, operation_type, params, status)
           VALUES($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 'pending')`,
          [newUuid(), runId, p.server_id, i, p.kind, p.label, p.operation_type, JSON.stringify(p.params)]
        );
      }
      if (planned.length === 0) {
        await client.query(
          `UPDATE maintenance_runs SET status = 'completed', finished_at = $2 WHERE id = $1`,
          [runId, now]
        );
      }
    });
    await pool
      .query(
        `INSERT INTO maintenance_notifications(id, window_id, run_id, occurrence_start, kind, title, message, recipients)
         VALUES($1, $2, $3, $4, 'started', $5, $6, $7::text[])`,
        [
          newUuid(),
          w.id,
          runId,
          occ.start,
          `Maintenance started: ${w.title}`,
          `${targets.length} servers, ${planned.length} actions`,
          w.responsible || [],
        ]
      )
      .catch(() => {});
  } catch {
    // Ignore duplicate race across replicas
  }
}

async function advanceMaintenanceRun(pool, run, now) {
  const { rows: steps } = await pool.query(
    `SELECT * FROM maintenance_run_steps WHERE run_id = $1 ORDER BY step_index ASC`,
    [run.id]
  );
  if (steps.length === 0) return;

  // Update running steps from operation_jobs
  for (const st of steps) {
    if (st.status !== 'running' || !st.operation_id) continue;
    const { rows: ops } = await pool.query(
      `SELECT status, error, output_summary FROM operation_jobs WHERE id = $1`,
      [st.operation_id]
    );
    if (ops.length === 0) continue;
    const op = ops[0];
    if (op.status === 'succeeded') {
      await pool.query(
        `UPDATE maintenance_run_steps SET status = 'succeeded', message = $2, finished_at = $3 WHERE id = $1`,
        [st.id, op.output_summary || 'succeeded', now]
      );
      st.status = 'succeeded';
    } else if (['failed', 'timed_out', 'cancelled'].includes(op.status)) {
      await pool.query(
        `UPDATE maintenance_run_steps SET status = 'failed', message = $2, finished_at = $3 WHERE id = $1`,
        [st.id, op.error || op.status, now]
      );
      st.status = 'failed';
    }
  }

  // Group by server_id to dispatch next pending step if none running on that server
  const byServer = new Map();
  for (const st of steps) {
    if (!byServer.has(st.server_id)) byServer.set(st.server_id, []);
    byServer.get(st.server_id).push(st);
  }

  for (const [serverId, sSteps] of byServer.entries()) {
    const active = sSteps.some((x) => x.status === 'running' || x.status === 'verifying');
    const failed = sSteps.some((x) => x.status === 'failed');
    if (active || failed) continue;
    const nextPending = sSteps.find((x) => x.status === 'pending');
    if (!nextPending) continue;
    try {
      const op = await createOperationRow(pool, {
        serverId,
        type: nextPending.operation_type,
        params: nextPending.params || {},
        actor: 'maintenance-engine',
        reason: nextPending.label || 'scheduled maintenance',
        idempotencyKey: `maint-${run.id}-${nextPending.id}`,
      });
      await pool.query(
        `UPDATE maintenance_run_steps
         SET status = 'running', operation_id = $2, started_at = $3
         WHERE id = $1`,
        [nextPending.id, op.id, now]
      );
      nextPending.status = 'running';
    } catch (err) {
      await pool.query(
        `UPDATE maintenance_run_steps
         SET status = 'failed', message = $2, finished_at = $3
         WHERE id = $1`,
        [nextPending.id, err.message || 'could not queue operation', now]
      );
      nextPending.status = 'failed';
    }
  }

  const allDone = steps.every((x) => ['succeeded', 'failed', 'skipped'].includes(x.status));
  if (allDone) {
    const anyFailed = steps.some((x) => x.status === 'failed');
    const finalStatus = anyFailed ? 'failed' : 'completed';
    await pool.query(
      `UPDATE maintenance_runs SET status = $2, message = $3, finished_at = $4 WHERE id = $1 AND status = 'running'`,
      [run.id, finalStatus, anyFailed ? 'one or more steps failed' : 'all steps completed', now]
    );
  }
}

export async function backupAndRestoreTick(pool, now = new Date()) {
  const client = await pool.connect();
  try {
    const lockRes = await client.query('SELECT pg_try_advisory_lock($1) AS got', [BACKUP_LOCK_ID]);
    if (!lockRes.rows[0]?.got) return;
    try {
      // 1. Dispatch due backup jobs
      const { rows: dueJobs } = await client.query(
        `SELECT * FROM backup_jobs
         WHERE status = 'queued' AND (retry_after IS NULL OR retry_after <= $1)
         ORDER BY priority DESC, created_at ASC LIMIT 25`,
        [now]
      );
      for (const j of dueJobs) {
        let policy = null;
        if (j.policy_id) {
          const pr = await client.query('SELECT * FROM backup_policies WHERE id = $1', [j.policy_id]);
          policy = pr.rows[0] || null;
          if (!policy) {
            await client.query(
              `UPDATE backup_jobs SET status = 'failed', error = 'policy was deleted', completed_at = $2 WHERE id = $1`,
              [j.id, now]
            );
            continue;
          }
          const actRes = await client.query(
            `SELECT count(*)::int AS c FROM backup_jobs WHERE policy_id = $1 AND status IN ('running','verifying')`,
            [policy.id]
          );
          if ((actRes.rows[0]?.c || 0) >= policy.max_concurrent) continue;
        }
        const params = {
          job_id: j.id,
          kind: j.kind,
          paths: j.kind === 'full' ? ['/'] : policy?.include_paths || [],
          excludes: policy?.exclude_paths || [],
          targets: policy?.targets || [],
          bandwidth_kbps: policy?.bandwidth_kbps || 0,
          tags: ['hostkit', `kind-${String(j.kind).replace(/_/g, '-')}`],
        };
        try {
          const op = await createOperationRow(pool, {
            serverId: j.server_id,
            type: 'backup.run',
            params,
            actor: 'backup-engine',
            reason: policy ? `backup:${policy.name}` : 'manual backup',
            idempotencyKey: `backup-${j.id}-${j.attempt}`,
          });
          await client.query(
            `UPDATE backup_jobs SET status = 'running', operation_id = $2, started_at = COALESCE(started_at, $3) WHERE id = $1 AND status = 'queued'`,
            [j.id, op.id, now]
          );
        } catch (err) {
          await client.query(
            `UPDATE backup_jobs SET status = 'failed', error = $2, completed_at = $3 WHERE id = $1`,
            [j.id, `could not queue operation: ${err.message}`, now]
          );
        }
      }

      // 2. Monitor active backup jobs
      const { rows: activeBackups } = await client.query(
        `SELECT * FROM backup_jobs WHERE status IN ('running','verifying')`
      );
      for (const j of activeBackups) {
        const opId = j.status === 'verifying' ? j.verify_operation_id : j.operation_id;
        if (!opId) continue;
        const { rows: ops } = await client.query('SELECT * FROM operation_jobs WHERE id = $1', [opId]);
        if (ops.length === 0) continue;
        const op = ops[0];
        if (['queued', 'pending', 'running'].includes(op.status)) {
          if (j.status === 'running' && op.progress !== j.progress) {
            await client.query(
              `UPDATE backup_jobs SET progress = $2, message = $3 WHERE id = $1`,
              [j.id, Math.floor((op.progress || 0) * 0.9), op.message || '']
            );
          }
          continue;
        }
        if (j.status === 'verifying') {
          const ok = op.status === 'succeeded';
          await client.query(
            `UPDATE backup_jobs
             SET status = $2, message = $3, error = $4, progress = 100, completed_at = $5
             WHERE id = $1`,
            [
              j.id,
              ok ? 'succeeded' : 'failed',
              ok ? 'backup uploaded and integrity verified' : 'integrity check failed',
              ok ? '' : op.error || op.status,
              now,
            ]
          );
          await client.query(
            `UPDATE backup_recovery_points SET verification = $2, verified_at = $3 WHERE job_id = $1`,
            [j.id, ok ? 'integrity_ok' : 'failed', now]
          );
          continue;
        }
        if (op.status !== 'succeeded') {
          await client.query(
            `UPDATE backup_jobs SET status = 'failed', message = 'failed', error = $2, completed_at = $3 WHERE id = $1`,
            [j.id, op.error || op.status, now]
          );
          await client
            .query(
              `INSERT INTO backup_notifications(id, job_id, server_id, kind, title, message)
               VALUES($1, $2, $3, 'failed', 'Backup failed', $4)`,
              [newUuid(), j.id, j.server_id, op.error || op.status]
            )
            .catch(() => {});
          continue;
        }
        const snaps = Array.isArray(op.result?.snapshots) ? op.result.snapshots : [];
        let filesNew = 0;
        let filesTotal = 0;
        let bytesAdded = 0;
        let bytesProc = 0;
        let lastSnapId = '';
        for (const s of snaps) {
          lastSnapId = s.snapshot_id || lastSnapId;
          filesNew += Number(s.files_new || 0);
          filesTotal += Number(s.files_total || 0);
          bytesAdded += Number(s.bytes_added || 0);
          bytesProc += Number(s.bytes_processed || 0);
          await client
            .query(
              `INSERT INTO backup_recovery_points(
                 id, job_id, policy_id, server_id, destination_id, snapshot_id, kind, paths,
                 size_bytes, added_bytes, file_count
               ) VALUES($1,$2,$3,$4,$5,$6,$7,$8::text[],$9,$10,$11)`,
              [
                newUuid(),
                j.id,
                j.policy_id || null,
                j.server_id,
                j.destination_id,
                s.snapshot_id || '',
                j.kind,
                s.paths || [],
                Number(s.bytes_processed || 0),
                Number(s.bytes_added || 0),
                Number(s.files_total || 0),
              ]
            )
            .catch(() => {});
        }
        await client.query(
          `UPDATE backup_jobs
           SET status = 'succeeded', message = 'backup completed', progress = 100,
               snapshot_id = $2, files_new = $3, files_total = $4, bytes_added = $5, bytes_processed = $6,
               completed_at = $7
           WHERE id = $1`,
          [j.id, lastSnapId, filesNew, filesTotal, bytesAdded, bytesProc, now]
        );
      }

      // 3. Monitor restore jobs, restore tests, and snapshots
      const { rows: activeRestores } = await client.query(
        `SELECT * FROM restore_jobs WHERE status IN ('queued','running') AND operation_id IS NOT NULL`
      );
      for (const r of activeRestores) {
        const { rows: ops } = await client.query('SELECT * FROM operation_jobs WHERE id = $1', [
          r.operation_id,
        ]);
        if (ops.length === 0) continue;
        const op = ops[0];
        if (op.status === 'succeeded') {
          await client.query(
            `UPDATE restore_jobs
             SET status = 'succeeded', message = 'restore completed', progress = 100,
                 output_summary = $2, completed_at = $3
             WHERE id = $1`,
            [r.id, op.output_summary || '', now]
          );
        } else if (['failed', 'timed_out', 'cancelled'].includes(op.status)) {
          await client.query(
            `UPDATE restore_jobs
             SET status = $2, message = 'restore ' || $2, error = $3, completed_at = $4
             WHERE id = $1`,
            [r.id, op.status === 'cancelled' ? 'cancelled' : 'failed', op.error || op.status, now]
          );
        } else {
          await client.query(
            `UPDATE restore_jobs SET status = 'running', message = $2, progress = $3 WHERE id = $1`,
            [r.id, op.message || '', op.progress || 0]
          );
        }
      }

      const { rows: activeTests } = await client.query(
        `SELECT * FROM restore_tests WHERE status IN ('queued','running') AND operation_id IS NOT NULL`
      );
      for (const t of activeTests) {
        const { rows: ops } = await client.query('SELECT * FROM operation_jobs WHERE id = $1', [
          t.operation_id,
        ]);
        if (ops.length === 0) continue;
        const op = ops[0];
        if (op.status === 'succeeded') {
          await client.query(
            `UPDATE restore_tests SET status = 'passed', output_summary = $2, completed_at = $3 WHERE id = $1`,
            [t.id, op.output_summary || '', now]
          );
          if (t.recovery_point_id) {
            await client.query(
              `UPDATE backup_recovery_points SET verification = 'restore_tested', verified_at = $2 WHERE id = $1`,
              [t.recovery_point_id, now]
            );
          }
        } else if (['failed', 'timed_out', 'cancelled'].includes(op.status)) {
          await client.query(
            `UPDATE restore_tests SET status = 'failed', error = $2, completed_at = $3 WHERE id = $1`,
            [t.id, op.error || op.status, now]
          );
        }
      }

      const { rows: activeSnaps } = await client.query(
        `SELECT * FROM snapshots WHERE status IN ('creating','deleting') AND operation_id IS NOT NULL`
      );
      for (const sn of activeSnaps) {
        const { rows: ops } = await client.query('SELECT * FROM operation_jobs WHERE id = $1', [
          sn.operation_id,
        ]);
        if (ops.length === 0) continue;
        const op = ops[0];
        if (op.status === 'succeeded') {
          const nextStatus = sn.status === 'deleting' ? 'deleted' : 'ready';
          await client.query(
            `UPDATE snapshots SET status = $2, error = '' WHERE id = $1`,
            [sn.id, nextStatus]
          );
        } else if (['failed', 'timed_out', 'cancelled'].includes(op.status)) {
          await client.query(
            `UPDATE snapshots SET status = 'failed', error = $2 WHERE id = $1`,
            [sn.id, op.error || op.status]
          );
        }
      }
    } finally {
      await client.query('SELECT pg_advisory_unlock($1)', [BACKUP_LOCK_ID]).catch(() => {});
    }
  } finally {
    client.release();
  }
}

const certCache = new Map();

function probeTLSCertDays(host) {
  return new Promise((resolve) => {
    const cleanHost = String(host || '').split(':')[0];
    if (!cleanHost) return resolve({ ok: false, daysLeft: 0 });
    const socket = tls.connect(
      { host: cleanHost, port: 443, servername: cleanHost, rejectUnauthorized: false, timeout: 4000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || !cert.valid_to) return resolve({ ok: false, daysLeft: 0 });
          const daysLeft = (Date.parse(cert.valid_to) - Date.now()) / (24 * 60 * 60 * 1000);
          resolve({ ok: Number.isFinite(daysLeft), daysLeft });
        } catch {
          socket.destroy();
          resolve({ ok: false, daysLeft: 0 });
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ ok: false, daysLeft: 0 });
    });
    socket.on('error', () => {
      socket.destroy();
      resolve({ ok: false, daysLeft: 0 });
    });
  });
}

function compareRule(op, val, threshold) {
  if (op === 'lt') return val < threshold;
  if (op === 'eq') return val === threshold;
  return val > threshold;
}

export async function evaluateAlertsTick(pool, cfg, evalState) {
  const now = new Date();
  const nowMs = now.getTime();
  const { rows: rules } = await pool.query('SELECT * FROM alert_rules WHERE enabled = true');
  const byMetric = new Map();
  for (const r of rules) {
    if (!byMetric.has(r.metric)) byMetric.set(r.metric, []);
    byMetric.get(r.metric).push(r);
  }

  const { rows: servers } = await pool.query('SELECT * FROM servers');
  const { rows: srvRuleRows } = await pool.query('SELECT * FROM server_alert_rules');
  const srvRules = new Map(srvRuleRows.map((r) => [r.server_id, r]));

  const created = [];
  const events = [];

  async function resolveMetric(serverId, metric) {
    const { rows } = await pool.query(
      `UPDATE alerts SET status = 'resolved', resolved_at = now()
       WHERE server_id = $1 AND metric = $2 AND status IN ('active', 'acknowledged')
       RETURNING *`,
      [serverId, metric]
    );
    for (const al of rows) {
      events.push({ alert: al, resolved: true });
    }
  }

  async function raiseAlert(server, rule, value, title, message) {
    const existing = await pool.query(
      `SELECT id FROM alerts
       WHERE server_id = $1 AND metric = $2 AND status IN ('active', 'acknowledged')
       LIMIT 1`,
      [server.id, rule ? rule.metric : 'custom']
    );
    if (existing.rows.length > 0) return;

    const { rows } = await pool.query(
      `INSERT INTO alerts(server_id, rule_id, metric, severity, title, message, value, threshold, status)
       VALUES($1, $2, $3, $4, $5, $6, $7, $8, 'active')
       RETURNING *`,
      [
        server.id,
        rule?.id || null,
        rule?.metric || 'custom',
        rule?.severity || 'warning',
        title,
        message,
        value,
        rule?.threshold ?? null,
      ]
    );
    if (rows[0]) {
      const al = { ...rows[0], server_name: server.name };
      created.push(al);
      events.push({ alert: al, resolved: false });
    }
  }

  for (const s of servers) {
    const sr = srvRules.get(s.id);
    if (sr && sr.silenced_until && new Date(sr.silenced_until).getTime() > nowMs) {
      continue;
    }

    // agent_offline
    const offlineRules = byMetric.get('agent_offline') || [];
    if (offlineRules.length > 0 && s.created_at) {
      const ref = s.last_seen ? new Date(s.last_seen) : new Date(s.created_at);
      const ageSec = (nowMs - ref.getTime()) / 1000;
      let breached = false;
      for (const rule of offlineRules) {
        if (compareRule(rule.operator, ageSec, Number(rule.threshold))) {
          breached = true;
          const msg = s.last_seen
            ? `No heartbeat from ${s.name} for ${Math.round(ageSec)}s (threshold ${rule.threshold}s)`
            : `The agent on ${s.name} has never connected (registered ${Math.round(ageSec)}s ago)`;
          await raiseAlert(s, rule, ageSec, `Agent offline on ${s.name}`, msg);
          break;
        }
      }
      if (!breached) await resolveMetric(s.id, 'agent_offline');
    }

    // cpu / memory / disk from latest telemetry
    const needPerf =
      (byMetric.get('cpu')?.length || 0) +
      (byMetric.get('memory')?.length || 0) +
      (byMetric.get('disk')?.length || 0);
    if (needPerf > 0) {
      const latest = await buildLatestPayload(pool, s, cfg, nowMs).catch(() => null);
      if (latest && !latest.stale) {
        const memPct =
          latest.memory_total_bytes > 0
            ? (latest.memory_used_bytes / latest.memory_total_bytes) * 100
            : 0;
        const diskPct =
          latest.disk_total_bytes > 0
            ? (latest.disk_used_bytes / latest.disk_total_bytes) * 100
            : 0;
        const values = {
          cpu: Number(latest.cpu_percent || 0),
          memory: memPct,
          disk: diskPct,
        };
        const labels = { cpu: 'CPU', memory: 'Memory', disk: 'Disk' };
        for (const [metric, val] of Object.entries(values)) {
          const rs = byMetric.get(metric) || [];
          let breached = false;
          for (const rule of rs) {
            const key = `${s.id}|${rule.id}`;
            if (!compareRule(rule.operator, val, Number(rule.threshold))) {
              evalState.breachSince.delete(key);
              continue;
            }
            breached = true;
            if (!evalState.breachSince.has(key)) {
              evalState.breachSince.set(key, nowMs);
            }
            const sinceMs = evalState.breachSince.get(key);
            if (nowMs - sinceMs >= (Number(rule.duration_seconds) || 0) * 1000) {
              await raiseAlert(
                s,
                rule,
                val,
                `High ${labels[metric]} usage on ${s.name}`,
                `${labels[metric]} usage ${val.toFixed(1)}% exceeded threshold ${rule.threshold}%`
              );
            }
          }
          if (!breached) await resolveMetric(s.id, metric);
        }
      }
    }

    // certificate_expiry
    const certRules = byMetric.get('certificate_expiry') || [];
    if (certRules.length > 0 && s.host) {
      let cached = certCache.get(s.host);
      if (!cached || nowMs - cached.at > 6 * 60 * 60 * 1000) {
        const res = await probeTLSCertDays(s.host);
        cached = { at: nowMs, ...res };
        certCache.set(s.host, cached);
      }
      if (cached.ok) {
        let breached = false;
        for (const rule of certRules) {
          if (compareRule(rule.operator, cached.daysLeft, Number(rule.threshold))) {
            breached = true;
            await raiseAlert(
              s,
              rule,
              cached.daysLeft,
              `TLS certificate expiring on ${s.name}`,
              `Certificate served by ${s.host} expires in ${Math.round(cached.daysLeft)} days`
            );
          }
        }
        if (!breached) await resolveMetric(s.id, 'certificate_expiry');
      }
    }
  }

  // Dispatch notifications for new/resolved alerts
  if (events.length > 0) {
    const { rows: channels } = await pool.query(
      'SELECT * FROM notification_channels WHERE enabled = true'
    );
    const { rows: srvNotifs } = await pool.query('SELECT * FROM server_notifications');
    const srvNotifMap = new Map(srvNotifs.map((n) => [n.server_id, n]));

    for (const ev of events) {
      const al = ev.alert;
      const title = ev.resolved ? `[Resolved] ${al.title}` : al.title;
      const sn = al.server_id ? srvNotifMap.get(al.server_id) : null;
      if (sn && !sn.inherit_global && Array.isArray(sn.channels_json)) {
        for (const ch of sn.channels_json) {
          if (ch?.enabled !== false) {
            await sendServerChannelNotification(ch, title, al.message, al, ev.resolved).catch(
              () => {}
            );
          }
        }
      } else {
        for (const ch of channels) {
          await sendGlobalNotification(ch, title, al.message, al.severity).catch(() => {});
        }
      }
    }
  }

  // Escalate stale active alerts
  const polRes = await pool
    .query(`SELECT value_json FROM global_settings WHERE key = 'alert_policies' LIMIT 1`)
    .catch(() => ({ rows: [] }));
  const pol = polRes.rows[0]?.value_json || {};
  if (pol.escalation_enabled) {
    const afterMin = Math.max(1, Number(pol.escalate_after_minutes || 30));
    const maxLvl = Math.max(1, Number(pol.max_escalation_level || 3));
    await pool
      .query(
        `UPDATE alerts
         SET escalation_level = escalation_level + 1, escalated_at = now()
         WHERE status = 'active'
           AND escalation_level < $2
           AND COALESCE(escalated_at, created_at) <= now() - ($1 || ' minutes')::interval`,
        [afterMin, maxLvl]
      )
      .catch(() => {});
  }
}

export function startBackgroundLoops(ctx) {
  const timers = [];
  const evalState = { breachSince: new Map() };

  const safeLoop = (name, intervalMs, fn) => {
    let running = false;
    const t = setInterval(async () => {
      if (running) return;
      running = true;
      try {
        await fn();
      } catch (err) {
        console.error(`${name}:`, err?.message || err);
      } finally {
        running = false;
      }
    }, intervalMs);
    t.unref?.();
    timers.push(t);
  };

  if (String(process.env.RUN_MAINTENANCE || 'true').toLowerCase() !== 'false') {
    safeLoop('maintenance', ctx.cfg.maintenanceIntervalMs, () =>
      runTelemetryMaintenance(ctx.pool, ctx.cfg)
    );
    safeLoop('expire-operations', 5000, () => expireOperations(ctx.pool));
    safeLoop('reboot-tracker', 5000, () => trackRebootsTick(ctx.pool));
    safeLoop('maintenance-engine', 15000, () => maintenanceEngineTick(ctx.pool));
  }

  if (String(process.env.RUN_BACKUP_ENGINE || 'true').toLowerCase() !== 'false') {
    safeLoop('backup-restore-engine', 20000, () => backupAndRestoreTick(ctx.pool));
  }

  if (String(process.env.RUN_ALERT_ENGINE || 'true').toLowerCase() !== 'false') {
    safeLoop('alert-evaluator', 30000, () => evaluateAlertsTick(ctx.pool, ctx.cfg, evalState));
  }

  return {
    stop() {
      for (const t of timers) clearInterval(t);
      timers.length = 0;
    },
  };
}
