import { withTransaction } from '../db/pool.js';
import { auditEvent, actorFromReq } from '../middleware/auth.js';
import { isUuid, newUuid, resolveStatus, ServerStatus, summarizeIPs } from './crypto.js';
import {
  blockedByRestriction,
  capabilitiesSupport,
  roleMayRun,
  validateOperation,
} from './operations.js';

export const SERVER_COLS = `
  id, name, kind, host, os, last_seen, created_at, hostname, kernel, arch,
  cpu_model, logical_cores, memory_total_bytes, boot_time, agent_version,
  last_collected_at, environment, role, group_id,
  (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) AS agent_disconnected
`;

export async function getServersInMaintenance(pool) {
  const { rows } = await pool.query(
    `SELECT DISTINCT unnest(server_ids) AS id
     FROM maintenance_runs
     WHERE status = 'running' AND suppress_alerts = true`
  );
  return new Set(rows.map((r) => String(r.id)));
}

export function formatServerRow(row, cfg, maintSet = null, nowMs = Date.now()) {
  const lastSeen = row.last_seen ? new Date(row.last_seen) : null;
  const disconnected = Boolean(row.agent_disconnected);
  const status = resolveStatus(lastSeen, disconnected, nowMs, cfg);
  const out = {
    id: row.id,
    name: row.name,
    kind: row.kind,
    host: row.host,
    os: row.os || '',
    status,
    created_at: row.created_at,
    hostname: row.hostname || '',
    kernel: row.kernel || '',
    arch: row.arch || '',
    cpu_model: row.cpu_model || '',
    logical_cores: Number(row.logical_cores || 0),
    memory_total_bytes: Number(row.memory_total_bytes || 0),
    agent_version: row.agent_version || '',
    agent_disconnected: disconnected,
    in_maintenance: maintSet ? maintSet.has(String(row.id)) : false,
    environment: row.environment || 'production',
    role: row.role || 'general',
    group_id: row.group_id || null,
  };
  if (lastSeen) {
    out.last_seen = lastSeen.toISOString();
    out.heartbeat_age_seconds = Math.floor((nowMs - lastSeen.getTime()) / 1000);
  }
  if (row.boot_time) out.boot_time = new Date(row.boot_time).toISOString();
  if (row.last_collected_at) out.last_collected_at = new Date(row.last_collected_at).toISOString();
  return out;
}

export async function buildLatestPayload(pool, serverId, state, cfg, now = new Date()) {
  const { rows } = await pool.query(
    `SELECT collected_at, received_at, agent_version, snapshot
     FROM server_latest_metrics WHERE server_id = $1`,
    [serverId]
  );
  if (rows.length === 0) return null;

  const row = rows[0];
  const snap = typeof row.snapshot === 'string' ? JSON.parse(row.snapshot) : row.snapshot;
  const collectedAt = new Date(row.collected_at);
  const st = resolveStatus(state.lastSeen, state.revoked, now.getTime(), cfg);

  const cpuPct = Number(snap?.cpu?.usage_percent || 0);
  const memTotal = Number(snap?.memory?.total_bytes || 0);
  const memUsed = Number(snap?.memory?.used_bytes || 0);
  const load1 = Number(snap?.system?.load1 || 0);
  let diskTotal = 0;
  let diskUsed = 0;
  for (const d of snap?.disks || []) {
    if (d.mount_point === '/') {
      diskTotal = Number(d.total_bytes || 0);
      diskUsed = Number(d.used_bytes || 0);
    }
  }

  const addrs = [];
  for (const it of snap?.network?.interfaces || []) {
    for (const a of it.addresses || []) addrs.push(a);
  }

  return {
    collected_at: collectedAt.toISOString(),
    received_at: new Date(row.received_at).toISOString(),
    agent_version: row.agent_version || '',
    metrics: snap,
    status: st,
    stale: st !== ServerStatus.ONLINE,
    age_seconds: Math.floor((now.getTime() - collectedAt.getTime()) / 1000),
    cpu_percent: cpuPct,
    memory_total_bytes: memTotal,
    memory_used_bytes: memUsed,
    disk_total_bytes: diskTotal,
    disk_used_bytes: diskUsed,
    load1,
    ip_addresses: summarizeIPs(addrs),
  };
}

const RANGES_MS = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '6h': 6 * 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};
const MAX_SPAN_MS = 90 * 24 * 60 * 60 * 1000;
const TARGET_POINTS = 300;
const ROLLUP_STEP_MS = 5 * 60 * 1000;
const MIN_RAW_STEP_MS = 5 * 1000;

export function planHistory(rangeName, fromStr, toStr, now = new Date(), rawRetentionMs = 7 * 24 * 60 * 60 * 1000) {
  let from;
  let to;
  if (fromStr) {
    from = new Date(fromStr);
    to = toStr ? new Date(toStr) : new Date(now);
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) {
      throw new Error('invalid from/to timestamp');
    }
  } else {
    const key = rangeName || '1h';
    const d = RANGES_MS[key];
    if (!d) {
      throw new Error(`unknown range "${key}" (use 15m, 1h, 6h, 24h, 7d or 30d)`);
    }
    to = new Date(now);
    from = new Date(to.getTime() - d);
  }

  const span = to.getTime() - from.getTime();
  if (span <= 0) throw new Error('from must be before to');
  if (span > MAX_SPAN_MS) throw new Error('range longer than 90d');

  const useRollup = from.getTime() < now.getTime() - rawRetentionMs;
  const minStep = useRollup ? ROLLUP_STEP_MS : MIN_RAW_STEP_MS;
  const rawStep = Math.max(minStep, Math.floor(span / TARGET_POINTS));
  const unit = useRollup ? ROLLUP_STEP_MS : 1000;
  const stepMs = Math.ceil(rawStep / unit) * unit;

  return {
    from,
    to,
    stepSeconds: Math.floor(stepMs / 1000),
    useRollup,
  };
}

const round2 = (v) => (v === null || v === undefined ? null : Math.round(Number(v) * 100) / 100);

export async function queryHistoryMetrics(pool, serverId, plan) {
  const stepInterval = `${plan.stepSeconds} seconds`;
  let sql;
  if (plan.useRollup) {
    sql = `
      SELECT date_bin($2::interval, bucket, TIMESTAMPTZ '2000-01-01') AS t,
             sum(samples)::int AS samples,
             sum(cpu_avg*samples)/NULLIF(sum(samples) FILTER (WHERE cpu_avg IS NOT NULL),0) AS cpu_avg,
             max(cpu_max) AS cpu_max,
             sum(mem_avg*samples)/NULLIF(sum(samples) FILTER (WHERE mem_avg IS NOT NULL),0) AS mem_avg,
             max(mem_max) AS mem_max,
             sum(swap_avg*samples)/NULLIF(sum(samples) FILTER (WHERE swap_avg IS NOT NULL),0) AS swap_avg,
             max(swap_max) AS swap_max,
             max(disk_max) AS disk_max,
             sum(rx_avg*samples)/NULLIF(sum(samples) FILTER (WHERE rx_avg IS NOT NULL),0) AS rx_avg,
             max(rx_max) AS rx_max,
             sum(tx_avg*samples)/NULLIF(sum(samples) FILTER (WHERE tx_avg IS NOT NULL),0) AS tx_avg,
             max(tx_max) AS tx_max,
             sum(load1_avg*samples)/NULLIF(sum(samples) FILTER (WHERE load1_avg IS NOT NULL),0) AS load1_avg,
             max(load1_max) AS load1_max,
             sum(iowait_avg*samples)/NULLIF(sum(samples) FILTER (WHERE iowait_avg IS NOT NULL),0) AS iowait_avg,
             max(iowait_max) AS iowait_max
      FROM metrics_rollup_5m
      WHERE server_id = $1 AND bucket >= $3 AND bucket < $4
      GROUP BY 1 ORDER BY 1
    `;
  } else {
    sql = `
      SELECT date_bin($2::interval, collected_at, TIMESTAMPTZ '2000-01-01') AS t,
             count(*)::int AS samples,
             avg(cpu) AS cpu_avg, max(cpu) AS cpu_max,
             avg(mem) AS mem_avg, max(mem) AS mem_max,
             avg(swap) AS swap_avg, max(swap) AS swap_max,
             max(disk) AS disk_max,
             avg(rx) AS rx_avg, max(rx) AS rx_max,
             avg(tx) AS tx_avg, max(tx) AS tx_max,
             avg(load1) AS load1_avg, max(load1) AS load1_max,
             avg(iowait) AS iowait_avg, max(iowait) AS iowait_max
      FROM (
        SELECT s.collected_at,
               c.usage_percent AS cpu,
               m.used_percent AS mem,
               sw.used_percent AS swap,
               (SELECT max(d.used_percent) FROM disk_metrics d WHERE d.server_id = s.server_id AND d.collected_at = s.collected_at) AS disk,
               CASE WHEN s.net_rate_valid THEN s.net_rx_bytes_per_sec END AS rx,
               CASE WHEN s.net_rate_valid THEN s.net_tx_bytes_per_sec END AS tx,
               s.load1,
               c.iowait_percent AS iowait
        FROM system_metrics s
        LEFT JOIN cpu_metrics c ON c.server_id = s.server_id AND c.collected_at = s.collected_at
        LEFT JOIN memory_metrics m ON m.server_id = s.server_id AND m.collected_at = s.collected_at
        LEFT JOIN swap_metrics sw ON sw.server_id = s.server_id AND sw.collected_at = s.collected_at
        WHERE s.server_id = $1 AND s.collected_at >= $3 AND s.collected_at < $4
      ) x
      GROUP BY 1 ORDER BY 1
    `;
  }

  const { rows } = await pool.query(sql, [serverId, stepInterval, plan.from, plan.to]);
  const points = rows.map((r) => ({
    t: new Date(r.t).toISOString(),
    samples: r.samples,
    cpu_avg: round2(r.cpu_avg),
    cpu_max: round2(r.cpu_max),
    memory_avg: round2(r.mem_avg),
    memory_max: round2(r.mem_max),
    swap_avg: round2(r.swap_avg),
    swap_max: round2(r.swap_max),
    disk_max: round2(r.disk_max),
    rx_bytes_per_sec_avg: round2(r.rx_avg),
    rx_bytes_per_sec_max: round2(r.rx_max),
    tx_bytes_per_sec_avg: round2(r.tx_avg),
    tx_bytes_per_sec_max: round2(r.tx_max),
    load1_avg: round2(r.load1_avg),
    load1_max: round2(r.load1_max),
    iowait_avg: round2(r.iowait_avg),
    iowait_max: round2(r.iowait_max),
  }));

  const disks = {};
  if (!plan.useRollup) {
    const { rows: drows } = await pool.query(
      `SELECT mount_point, date_bin($2::interval, collected_at, TIMESTAMPTZ '2000-01-01') AS t, max(used_percent) AS used_percent
       FROM disk_metrics
       WHERE server_id = $1 AND collected_at >= $3 AND collected_at < $4
       GROUP BY 1, 2 ORDER BY 1, 2`,
      [serverId, stepInterval, plan.from, plan.to]
    );
    for (const d of drows) {
      if (!disks[d.mount_point]) disks[d.mount_point] = [];
      disks[d.mount_point].push({ t: new Date(d.t).toISOString(), used_percent: Number(d.used_percent) });
    }
  }

  return {
    from: plan.from.toISOString(),
    to: plan.to.toISOString(),
    step_seconds: plan.stepSeconds,
    source: plan.useRollup ? 'rollup_5m' : 'raw',
    points,
    disks,
  };
}

export async function getAgentOperationsState(pool, serverId) {
  const { rows } = await pool.query(
    `SELECT agent_protocol, agent_capabilities, agent_capabilities_at, agent_last_poll_at,
            (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) AS revoked
     FROM servers WHERE id = $1`,
    [serverId]
  );
  if (rows.length === 0) return null;
  const r = rows[0];
  let caps = null;
  if (r.agent_capabilities && Object.keys(r.agent_capabilities).length > 0) {
    caps = r.agent_capabilities;
  }
  return {
    protocol_version: r.agent_protocol || 0,
    capabilities: caps,
    capabilities_at: r.agent_capabilities_at,
    last_poll_at: r.agent_last_poll_at,
    revoked: Boolean(r.revoked),
  };
}

export function unavailableReason(st, def) {
  if (!st || st.revoked) return 'the agent credential has been revoked';
  if (!st.capabilities) return 'the agent has not connected to the operations channel yet (agent 0.5 or newer is required)';
  if (!capabilitiesSupport(st.capabilities, def.type)) return 'the agent does not support this operation';
  if (def.privileged && !st.capabilities.privileged_helper) return "the agent's privileged helper is not installed";
  return '';
}

export async function createOperationRow(pool, opts) {
  const {
    serverId,
    type,
    params,
    timeoutSeconds,
    requestedBy,
    userId = null,
    idempotencyKey = '',
    retryOf = null,
    attempt = 1,
    queueTtlMs = 10 * 60 * 1000,
    auditMeta = {},
  } = opts;

  return withTransaction(pool, async (client) => {
    if (idempotencyKey) {
      const { rows: existing } = await client.query(
        'SELECT * FROM operation_jobs WHERE server_id = $1 AND idempotency_key = $2 LIMIT 1',
        [serverId, idempotencyKey]
      );
      if (existing.length > 0) {
        return { operation: existing[0], created: false };
      }
    }

    const id = newUuid();
    const now = new Date();
    const deadlineAt = new Date(now.getTime() + queueTtlMs);
    const { rows } = await client.query(
      `INSERT INTO operation_jobs(
         id, server_id, type, params, status, progress, message,
         requested_by, requested_by_user_id, idempotency_key,
         timeout_seconds, attempt, retry_of, created_at, updated_at, deadline_at
       )
       VALUES($1, $2, $3, $4::jsonb, 'queued', 0, '', $5, $6, $7, $8, $9, $10, $11, $11, $12)
       RETURNING *`,
      [
        id,
        serverId,
        type,
        JSON.stringify(params || {}),
        requestedBy,
        isUuid(userId) ? userId : null,
        idempotencyKey || null,
        timeoutSeconds,
        attempt,
        isUuid(retryOf) ? retryOf : null,
        now,
        deadlineAt,
      ]
    );

    await client.query(
      `INSERT INTO operation_events(operation_id, kind, status, progress, message, actor)
       VALUES($1, 'status', 'queued', 0, 'queued', $2)`,
      [id, requestedBy]
    );

    await client.query(
      `INSERT INTO audit_events(actor, action, server_id, metadata)
       VALUES($1, $2, $3, $4::jsonb)`,
      [
        requestedBy,
        `operation.${type}.queued`,
        serverId,
        JSON.stringify({ ...auditMeta, operation_id: id, type }),
      ]
    );

    return { operation: rows[0], created: true };
  });
}

export async function enqueueOperationFromRequest(ctx, req, serverId, input, retryOf = null, attempt = 1) {
  let validated;
  try {
    validated = validateOperation(input.type, input.params ?? {}, input.timeout_seconds ?? 0);
  } catch (err) {
    const code = err.code === 'UNKNOWN_TYPE' ? 400 : 422;
    const error = new Error(err.message);
    error.httpStatus = code;
    throw error;
  }

  const { request: validatedReq, definition: def } = validated;

  if (req.authUser && !roleMayRun(req.authUser.role, def)) {
    const error = new Error(`your role does not allow ${def.type}`);
    error.httpStatus = 403;
    throw error;
  }

  if (def.destructive && !input.confirm) {
    const error = new Error('this operation is destructive; resend with "confirm": true');
    error.httpStatus = 428;
    throw error;
  }

  const { rows: srvRows } = await ctx.pool.query('SELECT restrictions FROM servers WHERE id = $1', [serverId]);
  if (srvRows.length === 0) {
    const error = new Error('server not found');
    error.httpStatus = 404;
    throw error;
  }

  const restrictionRule = blockedByRestriction(def.type, srvRows[0].restrictions || []);
  if (restrictionRule) {
    const error = new Error(`cannot run ${def.type}: blocked by the server restriction ${restrictionRule}`);
    error.httpStatus = 409;
    throw error;
  }

  const st = await getAgentOperationsState(ctx.pool, serverId);
  const reason = unavailableReason(st, def);
  if (reason) {
    const error = new Error(`cannot run ${def.type}: ${reason}`);
    error.httpStatus = 409;
    throw error;
  }

  const { rows: cntRows } = await ctx.pool.query(
    `SELECT COUNT(*)::int AS n FROM operation_jobs WHERE server_id = $1 AND status IN ('queued','pending','running')`,
    [serverId]
  );
  if ((cntRows[0]?.n || 0) >= 32) {
    const error = new Error('too many operations in flight for this server');
    error.httpStatus = 429;
    throw error;
  }

  const idemKey = (req.get('idempotency-key') || '').trim();
  if (idemKey.length > 128) {
    const error = new Error('Idempotency-Key must be at most 128 characters');
    error.httpStatus = 400;
    throw error;
  }

  const res = await createOperationRow(ctx.pool, {
    serverId,
    type: validatedReq.type,
    params: validatedReq.params,
    timeoutSeconds: validatedReq.timeout_seconds,
    requestedBy: actorFromReq(req),
    userId: req.authUser?.id || null,
    idempotencyKey: idemKey,
    retryOf,
    attempt,
  });

  await auditEvent(ctx.pool, req, 'operation.requested', serverId, {
    operation_id: res.operation.id,
    type: validatedReq.type,
  });

  return { operation: res.operation, status: res.created ? 201 : 200 };
}
