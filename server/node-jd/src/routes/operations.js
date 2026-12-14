import { Router } from 'express';
import { withTransaction } from '../db/pool.js';
import {
  actorFromReq,
  auditEvent,
  authenticateAgent,
  requireRole,
} from '../middleware/auth.js';
import { isUuid, newUuid } from '../utils/crypto.js';
import {
  canTransition,
  capabilitiesSupport,
  definitionJSON,
  getDefinitions,
  isTerminalStatus,
  MIN_PROTOCOL_VERSION,
  normalizeCapabilities,
  PROTOCOL_VERSION,
  SCRUBBED_CONTENT_KEY,
  STATUSES,
  validateAgentReport,
} from '../utils/operations.js';
import {
  createOperationRow,
  enqueueOperationFromRequest,
  getAgentOperationsState,
  unavailableReason,
} from '../utils/storeHelpers.js';

const MAX_LONG_POLL = 20;
const POLL_INTERVAL_SEC = 5;
const RESULT_GRACE_MS = 30 * 1000;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function csvSafe(s) {
  const str = String(s || '');
  if (str && '=+-@\t\r'.includes(str[0])) {
    return `'${str}`;
  }
  return str;
}

function parseAuditQuery(q) {
  const operationId = String(q.operation_id || '').trim();
  const actionPrefix = String(q.action_prefix || '').trim();
  if (actionPrefix.length > 64) {
    return { error: 'action_prefix must be at most 64 characters' };
  }
  if (operationId && !isUuid(operationId)) {
    return { error: 'operation_id must be a UUID' };
  }
  let limit = 50;
  if (q.limit !== undefined && q.limit !== '') {
    limit = Number.parseInt(String(q.limit), 10);
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
      return { error: 'limit must be between 1 and 200' };
    }
  }
  let beforeId = 0;
  if (q.before !== undefined && q.before !== '') {
    beforeId = Number.parseInt(String(q.before), 10);
    if (!Number.isInteger(beforeId) || beforeId < 1) {
      return { error: 'invalid cursor' };
    }
  }
  return { operationId, actionPrefix, limit, beforeId };
}

async function listAudit(pool, filter) {
  const conds = [];
  const params = [];
  if (filter.serverId) {
    params.push(filter.serverId);
    conds.push(`server_id = $${params.length}`);
  }
  if (filter.operationId) {
    params.push(filter.operationId);
    conds.push(`metadata->>'operation_id' = $${params.length}`);
  }
  if (filter.actionPrefix) {
    params.push(`${filter.actionPrefix}%`);
    conds.push(`action LIKE $${params.length}`);
  }
  if (filter.beforeId > 0) {
    params.push(filter.beforeId);
    conds.push(`id < $${params.length}`);
  }
  const where = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
  const limit = filter.limit > 0 ? filter.limit : 50;
  params.push(limit);

  const { rows } = await pool.query(
    `SELECT id, actor, action, server_id, metadata, created_at
     FROM audit_events
     ${where}
     ORDER BY id DESC
     LIMIT $${params.length}`,
    params
  );
  return rows;
}

export function createOperationsRouter(ctx, requireAdmin) {
  const router = Router();

  // ---------------- Agent Operations Channel ----------------

  router.post('/agents/operations/poll', async (req, res, next) => {
    try {
      const serverId = await authenticateAgent(ctx, req, res, '');
      if (!serverId) return;

      const body = req.body || {};
      const proto = Number(body.protocol_version ?? 0);
      if (proto < MIN_PROTOCOL_VERSION || proto > PROTOCOL_VERSION) {
        return res.status(426).json({
          error: 'unsupported operations protocol',
          min_protocol_version: MIN_PROTOCOL_VERSION,
          protocol_version: PROTOCOL_VERSION,
        });
      }

      let caps;
      try {
        caps = normalizeCapabilities({ ...(body.capabilities || {}), protocol_version: proto });
      } catch (err) {
        return res.status(422).json({ error: `invalid capabilities: ${err.message}` });
      }

      const held = Array.isArray(body.held) ? body.held.filter(isUuid) : [];
      if (held.length > 256) {
        return res.status(422).json({ error: 'too many held operations' });
      }

      let maxOps = Number(body.max_operations ?? 4);
      if (!Number.isInteger(maxOps) || maxOps < 1 || maxOps > 16) maxOps = 4;

      let waitSec = Number(body.wait_seconds ?? MAX_LONG_POLL);
      if (!Number.isInteger(waitSec) || waitSec < 0 || waitSec > MAX_LONG_POLL) waitSec = MAX_LONG_POLL;

      const now = new Date();
      await ctx.pool.query(
        `UPDATE servers
         SET agent_protocol = $1,
             agent_capabilities = $2::jsonb,
             agent_capabilities_at = $3,
             agent_last_poll_at = $3,
             agent_version = COALESCE(NULLIF($4,''), agent_version)
         WHERE id = $5`,
        [proto, JSON.stringify(caps), now, caps.agent_version, serverId]
      );

      // Reconcile pending/running operations that the agent dropped (e.g. crash/restart)
      await withTransaction(ctx.pool, async (client) => {
        const { rows: lost } = await client.query(
          `UPDATE operation_jobs
           SET status = 'failed',
               error = 'agent lost operation state during restart',
               completed_at = $1,
               updated_at = $1
           WHERE server_id = $2
             AND status IN ('pending','running')
             AND dispatched_at < $3
             AND NOT (id = ANY($4::uuid[]))
           RETURNING id, type`,
          [now, serverId, new Date(now.getTime() - 10_000), held]
        );
        for (const op of lost) {
          await client.query(
            `INSERT INTO operation_events(operation_id, kind, status, message, actor)
             VALUES($1, 'status', 'failed', 'agent no longer holds operation', 'system')`,
            [op.id]
          );
        }
      });

      const supportedTypes = getDefinitions()
        .filter((d) => capabilitiesSupport(caps, d.type) && (!d.privileged || caps.privileged_helper))
        .map((d) => d.type);

      let limit = maxOps;
      if (caps.max_concurrent > 0) {
        limit = Math.min(limit, Math.max(0, caps.max_concurrent - held.length));
      }

      const deadlineMs = now.getTime() + waitSec * 1000;
      let cancelList = [];
      let assignments = [];
      let aborted = false;
      req.on('close', () => {
        aborted = true;
      });

      while (!aborted) {
        if (held.length > 0) {
          const { rows: crows } = await ctx.pool.query(
            `SELECT id FROM operation_jobs
             WHERE server_id = $1 AND id = ANY($2::uuid[])
               AND cancel_requested_at IS NOT NULL
               AND status IN ('pending','running')`,
            [serverId, held]
          );
          cancelList = crows.map((r) => r.id);
        }

        if (limit > 0 && supportedTypes.length > 0) {
          assignments = await withTransaction(ctx.pool, async (client) => {
            const claimNow = new Date();
            const { rows: claimed } = await client.query(
              `WITH picked AS (
                 SELECT id FROM operation_jobs
                 WHERE server_id = $1
                   AND status = 'queued'
                   AND type = ANY($2::text[])
                   AND deadline_at > $3
                 ORDER BY created_at ASC
                 LIMIT $4
                 FOR UPDATE SKIP LOCKED
               )
               UPDATE operation_jobs o
               SET status = 'pending',
                   dispatched_at = $3,
                   updated_at = $3,
                   deadline_at = $3 + (o.timeout_seconds * interval '1 second') + ($5::bigint * interval '1 millisecond')
               FROM picked
               WHERE o.id = picked.id
               RETURNING o.id, o.type, o.params, o.timeout_seconds, o.deadline_at, o.attempt`,
              [serverId, supportedTypes, claimNow, limit, RESULT_GRACE_MS]
            );
            for (const op of claimed) {
              await client.query(
                `INSERT INTO operation_events(operation_id, kind, status, message, actor)
                 VALUES($1, 'status', 'pending', 'dispatched to agent', 'agent')`,
                [op.id]
              );
            }
            return claimed;
          });
        }

        if (assignments.length > 0 || cancelList.length > 0 || Date.now() >= deadlineMs) {
          break;
        }
        await sleep(1000);
      }

      if (aborted) return;

      res.json({
        protocol_version: PROTOCOL_VERSION,
        operations: assignments.map((o) => ({
          id: o.id,
          type: o.type,
          params: o.params,
          timeout_seconds: o.timeout_seconds,
          deadline_at: new Date(o.deadline_at).toISOString(),
          attempt: o.attempt,
        })),
        cancel: cancelList,
        poll_after_seconds: assignments.length > 0 || cancelList.length > 0 ? 0 : POLL_INTERVAL_SEC,
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/agents/operations/:opId/report', async (req, res, next) => {
    try {
      const serverId = await authenticateAgent(ctx, req, res, '');
      if (!serverId) return;

      const opId = req.params.opId;
      if (!isUuid(opId)) return res.status(404).json({ error: 'operation not found' });

      let report;
      try {
        report = validateAgentReport(req.body);
      } catch (err) {
        return res.status(422).json({ error: err.message });
      }

      const now = new Date();
      const outcome = await withTransaction(ctx.pool, async (client) => {
        const { rows } = await client.query(
          `SELECT * FROM operation_jobs WHERE id = $1 AND server_id = $2 FOR UPDATE`,
          [opId, serverId]
        );
        if (rows.length === 0) return { kind: 'not_found' };
        const cur = rows[0];

        if (!canTransition(cur.status, report.status)) {
          return { kind: 'conflict', status: cur.status };
        }

        const terminal = isTerminalStatus(report.status);
        const nextProgress =
          report.progress !== null ? report.progress : report.status === 'succeeded' ? 100 : cur.progress;
        const nextStartedAt = cur.started_at || (report.status === 'running' ? now : null);
        const nextCompletedAt = terminal ? now : null;
        let nextParams = cur.params;
        if (terminal && cur.type === 'file.write') {
          nextParams = { [SCRUBBED_CONTENT_KEY]: true };
        }

        const { rows: updated } = await client.query(
          `UPDATE operation_jobs
           SET status = $1,
               progress = $2,
               message = COALESCE(NULLIF($3,''), message),
               output_summary = CASE WHEN $4 <> '' THEN $4 ELSE output_summary END,
               result = COALESCE($5::jsonb, result),
               error = CASE WHEN $6 <> '' THEN $6 ELSE error END,
               params = $7::jsonb,
               started_at = COALESCE($8, started_at),
               completed_at = $9,
               updated_at = $10
           WHERE id = $11
           RETURNING *`,
          [
            report.status,
            nextProgress,
            report.message,
            report.output,
            report.result ? JSON.stringify(report.result) : null,
            report.error,
            JSON.stringify(nextParams),
            nextStartedAt,
            nextCompletedAt,
            now,
            opId,
          ]
        );

        const evKind = cur.status !== report.status ? 'status' : 'progress';
        await client.query(
          `INSERT INTO operation_events(operation_id, kind, status, progress, message, actor)
           VALUES($1, $2, $3, $4, $5, 'agent')`,
          [opId, evKind, report.status, nextProgress, report.message || report.error || '']
        );

        if (terminal) {
          await client.query(
            `INSERT INTO audit_events(actor, action, server_id, metadata)
             VALUES('agent', $1, $2, $3::jsonb)`,
            [
              `operation.${cur.type}.${report.status}`,
              serverId,
              JSON.stringify({ operation_id: opId, status: report.status, error: report.error || undefined }),
            ]
          );
        }

        return {
          kind: 'ok',
          op: updated[0],
          cancelRequested: Boolean(updated[0].cancel_requested_at),
        };
      });

      if (outcome.kind === 'not_found') return res.status(404).json({ error: 'operation not found' });
      if (outcome.kind === 'conflict') {
        return res.status(409).json({ error: 'invalid status transition', status: outcome.status });
      }
      res.json({ status: outcome.op.status, cancel_requested: outcome.cancelRequested });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Dashboard Operations & Audit ----------------

  router.get('/operations/types', requireAdmin, (req, res) => {
    res.json({
      protocol_version: PROTOCOL_VERSION,
      types: getDefinitions().map(definitionJSON),
    });
  });

  router.get('/servers/:id/capabilities', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const st = await getAgentOperationsState(ctx.pool, id);
      if (!st) return res.status(404).json({ error: 'server not found' });

      const available = [];
      const unavailable = [];
      for (const def of getDefinitions()) {
        const jsonDef = definitionJSON(def);
        const reason = unavailableReason(st, def);
        if (reason) unavailable.push({ ...jsonDef, reason });
        else available.push(jsonDef);
      }
      res.json({
        ...st,
        available,
        unavailable,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/operations', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: srv } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });

      const conds = ['server_id = $1'];
      const params = [id];
      if (req.query.type) {
        params.push(String(req.query.type));
        conds.push(`type = $${params.length}`);
      }
      if (req.query.status) {
        const st = String(req.query.status);
        if (!STATUSES.includes(st)) return res.status(400).json({ error: 'invalid status filter' });
        params.push(st);
        conds.push(`status = $${params.length}`);
      }
      if (req.query.active === 'true') {
        conds.push(`status IN ('queued','pending','running')`);
      }
      let limit = 50;
      if (req.query.limit) {
        limit = Number.parseInt(String(req.query.limit), 10);
        if (!Number.isInteger(limit) || limit < 1 || limit > 200) {
          return res.status(400).json({ error: 'limit must be between 1 and 200' });
        }
      }
      params.push(limit);

      const { rows } = await ctx.pool.query(
        `SELECT * FROM operation_jobs
         WHERE ${conds.join(' AND ')}
         ORDER BY created_at DESC
         LIMIT $${params.length}`,
        params
      );
      res.json({ operations: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/operations', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const result = await enqueueOperationFromRequest(ctx, req, id, req.body || {}, null, 1);
      res.status(result.status).json(result.operation);
    } catch (err) {
      if (err.httpStatus) return res.status(err.httpStatus).json({ error: err.message });
      next(err);
    }
  });

  router.get('/servers/:id/operations/:opId', requireAdmin, async (req, res, next) => {
    const { id, opId } = req.params;
    if (!isUuid(id) || !isUuid(opId)) return res.status(404).json({ error: 'operation not found' });
    try {
      const { rows } = await ctx.pool.query(
        'SELECT * FROM operation_jobs WHERE server_id = $1 AND id = $2',
        [id, opId]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'operation not found' });
      const { rows: events } = await ctx.pool.query(
        'SELECT * FROM operation_events WHERE operation_id = $1 ORDER BY id ASC',
        [opId]
      );
      res.json({ operation: rows[0], events });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/operations/:opId/cancel', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const { id, opId } = req.params;
    if (!isUuid(id) || !isUuid(opId)) return res.status(404).json({ error: 'operation not found' });
    try {
      const actor = actorFromReq(req);
      const outcome = await withTransaction(ctx.pool, async (client) => {
        const { rows } = await client.query(
          'SELECT * FROM operation_jobs WHERE server_id = $1 AND id = $2 FOR UPDATE',
          [id, opId]
        );
        if (rows.length === 0) return { kind: 'not_found' };
        const op = rows[0];
        if (isTerminalStatus(op.status)) return { kind: 'conflict', status: op.status };

        const now = new Date();
        if (op.status === 'queued') {
          const { rows: updated } = await client.query(
            `UPDATE operation_jobs
             SET status = 'cancelled', cancel_requested_at = $1, cancel_requested_by = $2,
                 completed_at = $1, updated_at = $1
             WHERE id = $3 RETURNING *`,
            [now, actor, opId]
          );
          await client.query(
            `INSERT INTO operation_events(operation_id, kind, status, message, actor)
             VALUES($1, 'status', 'cancelled', 'cancelled before dispatch', $2)`,
            [opId, actor]
          );
          return { kind: 'ok', op: updated[0] };
        }

        const { rows: updated } = await client.query(
          `UPDATE operation_jobs
           SET cancel_requested_at = COALESCE(cancel_requested_at, $1),
               cancel_requested_by = CASE WHEN cancel_requested_by = '' THEN $2 ELSE cancel_requested_by END,
               updated_at = $1
           WHERE id = $3 RETURNING *`,
          [now, actor, opId]
        );
        await client.query(
          `INSERT INTO operation_events(operation_id, kind, status, message, actor)
           VALUES($1, 'cancel_requested', $2, 'cancellation requested', $3)`,
          [opId, op.status, actor]
        );
        return { kind: 'ok', op: updated[0] };
      });

      if (outcome.kind === 'not_found') return res.status(404).json({ error: 'operation not found' });
      if (outcome.kind === 'conflict') {
        return res.status(409).json({ error: `operation already ${outcome.status}` });
      }
      await auditEvent(ctx.pool, req, 'operation.cancel_requested', id, { operation_id: opId });
      res.json(outcome.op);
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/operations/:opId/retry', requireAdmin, async (req, res, next) => {
    const { id, opId } = req.params;
    if (!isUuid(id) || !isUuid(opId)) return res.status(404).json({ error: 'operation not found' });
    try {
      const { rows } = await ctx.pool.query(
        'SELECT * FROM operation_jobs WHERE server_id = $1 AND id = $2',
        [id, opId]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'operation not found' });
      const prev = rows[0];
      if (!isTerminalStatus(prev.status) || prev.status === 'succeeded') {
        return res.status(409).json({ error: 'only failed, cancelled or timed out operations can be retried' });
      }
      if (prev.params && prev.params[SCRUBBED_CONTENT_KEY]) {
        return res.status(409).json({ error: 'the file content of this operation is no longer stored; upload or save the file again' });
      }
      const result = await enqueueOperationFromRequest(
        ctx,
        req,
        id,
        {
          type: prev.type,
          params: prev.params,
          timeout_seconds: prev.timeout_seconds,
          confirm: Boolean(req.body?.confirm),
        },
        prev.id,
        prev.attempt + 1
      );
      res.status(result.status).json(result.operation);
    } catch (err) {
      if (err.httpStatus) return res.status(err.httpStatus).json({ error: err.message });
      next(err);
    }
  });

  // Audit
  router.get('/servers/:id/audit', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const f = parseAuditQuery(req.query);
      if (f.error) return res.status(400).json({ error: f.error });
      const events = await listAudit(ctx.pool, { ...f, serverId: id });
      const resp = { events };
      if (events.length === f.limit) resp.next_before = events[events.length - 1].id;
      res.json(resp);
    } catch (err) {
      next(err);
    }
  });

  router.get('/audit', requireAdmin, async (req, res, next) => {
    try {
      const f = parseAuditQuery(req.query);
      if (f.error) return res.status(400).json({ error: f.error });
      let serverId = '';
      if (req.query.server_id) {
        serverId = String(req.query.server_id).trim();
        if (!isUuid(serverId)) return res.status(400).json({ error: 'server_id must be a UUID' });
      }
      const events = await listAudit(ctx.pool, { ...f, serverId });
      const resp = { events };
      if (events.length === f.limit) resp.next_before = events[events.length - 1].id;
      res.json(resp);
    } catch (err) {
      next(err);
    }
  });

  router.get('/audit/export', requireAdmin, async (req, res, next) => {
    try {
      const format = String(req.query.format || 'csv').toLowerCase();
      if (format !== 'csv' && format !== 'json') {
        return res.status(400).json({ error: 'format must be csv or json' });
      }
      let serverId = '';
      if (req.query.server_id) {
        serverId = String(req.query.server_id).trim();
        if (!isUuid(serverId)) return res.status(400).json({ error: 'server_id must be a UUID' });
      }
      const actionPrefix = String(req.query.action_prefix || '').trim();
      let limit = 10_000;
      if (req.query.limit) {
        const n = Number.parseInt(String(req.query.limit), 10);
        if (n > 0 && n < limit) limit = n;
      }

      const events = await listAudit(ctx.pool, { serverId, actionPrefix, limit, beforeId: 0 });
      await auditEvent(ctx.pool, req, 'audit.export', serverId || null, { format, rows: events.length });

      const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15).replace('T', '-');
      res.setHeader('Content-Disposition', `attachment; filename="activity-${stamp}.${format}"`);
      if (format === 'json') {
        return res.json({ events });
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      const lines = ['id,created_at,actor,action,server_id,metadata'];
      for (const e of events) {
        const row = [
          e.id,
          new Date(e.created_at).toISOString(),
          csvSafe(e.actor),
          csvSafe(e.action),
          e.server_id || '',
          csvSafe(JSON.stringify(e.metadata || {})),
        ].map((cell) => `"${String(cell).replace(/"/g, '""')}"`);
        lines.push(row.join(','));
      }
      res.send(lines.join('\n') + '\n');
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Snapshots ----------------

  router.get('/servers/:id/snapshots', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const kind = String(req.query.kind || '').trim();
      const params = [id];
      const kindSql = kind ? `AND kind = $2` : '';
      if (kind) params.push(kind);
      const { rows } = await ctx.pool.query(
        `SELECT * FROM snapshots WHERE server_id = $1 AND status <> 'deleted' ${kindSql} ORDER BY created_at DESC`,
        params
      );
      res.json({ snapshots: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/snapshots', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const body = req.body || {};
      const kind = body.kind || 'local_fs';
      const snapId = newUuid();
      const { rows: srv } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });

      const opRes = await createOperationRow(ctx.pool, {
        serverId: id,
        type: 'snapshot.create',
        params: {
          snapshot_id: snapId,
          kind,
          provider: body.provider,
          volume: body.volume,
          name: body.name,
          description: body.description || '',
        },
        timeoutSeconds: 600,
        requestedBy: `user:${actorFromReq(req)}`,
      });

      const { rows } = await ctx.pool.query(
        `INSERT INTO snapshots(id, server_id, name, kind, provider, volume, status, operation_id, description, created_by)
         VALUES($1,$2,$3,$4,$5,$6,'creating',$7,$8,$9)
         RETURNING *`,
        [
          snapId,
          id,
          String(body.name || ''),
          kind,
          String(body.provider || ''),
          String(body.volume || ''),
          opRes.operation.id,
          String(body.description || ''),
          actorFromReq(req),
        ]
      );
      res.status(202).json({ snapshot: rows[0], operation: opRes.operation });
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'a snapshot with this name already exists' });
      next(err);
    }
  });

  router.post('/servers/:id/snapshots/discover', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const opRes = await createOperationRow(ctx.pool, {
        serverId: id,
        type: 'snapshot.list',
        params: { kind: '', provider: '' },
        timeoutSeconds: 120,
        requestedBy: `user:${actorFromReq(req)}`,
      });
      res.status(202).json({ operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  });

  const snapshotAction = (action) => async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const { id, snapId } = req.params;
    if (!isUuid(id) || !isUuid(snapId)) return res.status(404).json({ error: 'snapshot not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT * FROM snapshots WHERE id = $1 AND server_id = $2 AND status <> 'deleted'`,
        [snapId, id]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'snapshot not found' });
      const sn = rows[0];
      if (sn.status !== 'available' && !(action === 'delete' && sn.status === 'failed')) {
        return res.status(409).json({ error: `snapshot is ${sn.status}` });
      }
      if (action === 'delete' && sn.status === 'failed') {
        await ctx.pool.query(`UPDATE snapshots SET status = 'deleted', updated_at = now() WHERE id = $1`, [snapId]);
        return res.json({ ok: true });
      }
      const opRes = await createOperationRow(ctx.pool, {
        serverId: id,
        type: `snapshot.${action}`,
        params: {
          snapshot_id: sn.id,
          kind: sn.kind,
          provider: sn.provider,
          volume: sn.volume,
          name: sn.name,
        },
        timeoutSeconds: action === 'rollback' ? 1800 : 600,
        requestedBy: `user:${actorFromReq(req)}`,
      });
      const nextStatus = action === 'delete' ? 'deleting' : 'restoring';
      await ctx.pool.query(
        `UPDATE snapshots SET status = $1, operation_id = $2, updated_at = now() WHERE id = $3`,
        [nextStatus, opRes.operation.id, snapId]
      );
      res.status(202).json({ operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  };

  router.post('/servers/:id/snapshots/:snapId/rollback', requireAdmin, snapshotAction('rollback'));
  router.delete('/servers/:id/snapshots/:snapId', requireAdmin, snapshotAction('delete'));

  return router;
}
