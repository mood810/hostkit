import { Router } from 'express';
import {
  actorFromReq,
  auditEvent,
  authenticateAgent,
  requireRole,
} from '../middleware/auth.js';
import { isUuid, newUuid, Sealer } from '../utils/crypto.js';
import { isBackupOperation, isRestoreOperation, validateOperation } from '../utils/operations.js';
import { createOperationRow } from '../utils/storeHelpers.js';

export const BACKUP_KINDS = {
  filesystem: 'Selected directories',
  full: 'Full server filesystem (system pseudo-filesystems excluded)',
  config: 'System configuration (/etc, crontabs, systemd units)',
  postgres: 'PostgreSQL logical dump (pg_dump, transaction-consistent)',
  mysql: 'MySQL/MariaDB dump (--single-transaction)',
  docker_volumes: 'Docker named volumes',
};

const DEST_SECRET_KEYS = [
  'access_key_id',
  'secret_access_key',
  'account_id',
  'account_key',
  'service_account_json',
  'sftp_password',
  'sftp_private_key',
  'rest_user',
  'rest_password',
];

function backupSealer() {
  const { sealer, error } = Sealer.fromEnv('BACKUP_CREDENTIAL_KEY');
  return { sealer, error };
}

function buildRepositoryUrl(kind, config = {}, serverId) {
  const prefix = String(config.prefix || 'hostkit').replace(/^\/+|\/+$/g, '');
  const sub = `${prefix}/${serverId}`;
  switch (kind) {
    case 's3': {
      const ep = String(config.endpoint || 'https://s3.amazonaws.com').replace(/\/+$/, '');
      return `s3:${ep}/${config.bucket}/${sub}`;
    }
    case 'r2':
      return `s3:https://${config.account_id}.r2.cloudflarestorage.com/${config.bucket}/${sub}`;
    case 'b2':
      return `b2:${config.bucket}:${sub}`;
    case 'gcs':
      return `gs:${config.bucket}:/${sub}`;
    case 'sftp': {
      const port = config.port || 22;
      return `sftp:${config.user}@${config.host}:${port}:${String(config.path || '/backups').replace(/\/+$/, '')}/${serverId}`;
    }
    case 'rest':
      return `rest:${String(config.endpoint || '').replace(/\/+$/, '')}/${sub}`;
    default:
      return '';
  }
}

function redactDestination(d) {
  const secretsSet = {};
  for (const k of DEST_SECRET_KEYS) secretsSet[k] = false;
  if (d.credentials_sealed) {
    secretsSet.configured = true;
  }
  const { credentials_sealed, repo_password_sealed, ...rest } = d;
  return {
    ...rest,
    secrets_set: secretsSet,
  };
}

async function resolvePolicyTargets(pool, serverIds = [], groupIds = []) {
  const set = new Set((serverIds || []).filter(isUuid));
  if (Array.isArray(groupIds) && groupIds.length > 0) {
    const { rows } = await pool.query(
      'SELECT server_id FROM server_group_members WHERE group_id = ANY($1::uuid[])',
      [groupIds.filter(isUuid)]
    );
    for (const r of rows) set.add(r.server_id);
  }
  return [...set];
}

export function createBackupsRouter(ctx, requireAdmin) {
  const router = Router();

  // ---------------- Agent Backup Credentials ----------------

  router.post('/agents/backups/credentials', async (req, res, next) => {
    try {
      const serverId = await authenticateAgent(ctx, req, res, '');
      if (!serverId) return;

      const { operation_id: opId, destination_id: destId } = req.body || {};
      if (!isUuid(opId) || !isUuid(destId)) {
        return res.status(400).json({ error: 'operation_id and destination_id are required' });
      }

      const { sealer, error } = backupSealer();
      if (!sealer) {
        return res.status(503).json({ error: `backup encryption not configured: ${error?.message || 'key missing'}` });
      }

      const { rows: ops } = await ctx.pool.query(
        `SELECT type, status FROM operation_jobs WHERE id = $1 AND server_id = $2`,
        [opId, serverId]
      );
      if (ops.length === 0) return res.status(404).json({ error: 'operation not found' });
      const op = ops[0];
      if (!['pending', 'running'].includes(op.status)) {
        return res.status(409).json({ error: 'credentials are only released while the operation is active' });
      }
      if (!isBackupOperation(op.type) && !isRestoreOperation(op.type)) {
        return res.status(403).json({ error: 'operation type cannot receive backup credentials' });
      }

      const { rows: dests } = await ctx.pool.query('SELECT * FROM backup_destinations WHERE id = $1', [destId]);
      if (dests.length === 0) return res.status(404).json({ error: 'destination not found' });
      const dest = dests[0];

      const repoPassword = sealer.open(dest.repo_password_sealed, dest.id).toString('utf8');
      let secrets = {};
      if (dest.credentials_sealed) {
        secrets = JSON.parse(sealer.open(dest.credentials_sealed, dest.id).toString('utf8'));
      }

      res.json({
        destination_id: dest.id,
        kind: dest.kind,
        repository: buildRepositoryUrl(dest.kind, dest.config || {}, serverId),
        repo_password: repoPassword,
        config: dest.config || {},
        secrets,
      });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Backups Dashboard Endpoints ----------------

  router.get('/backups/kinds', requireAdmin, (req, res) => {
    const { sealer } = backupSealer();
    res.json({ kinds: BACKUP_KINDS, encryption_configured: Boolean(sealer) });
  });

  router.get('/backups/stats', requireAdmin, async (req, res, next) => {
    try {
      const serverId = req.query.server_id && isUuid(req.query.server_id) ? String(req.query.server_id) : null;
      const where = serverId ? 'WHERE server_id = $1' : '';
      const params = serverId ? [serverId] : [];
      const [jobsRes, rpRes, destRes] = await Promise.all([
        ctx.pool.query(
          `SELECT status, COUNT(*)::int AS count FROM backup_jobs ${where} GROUP BY status`,
          params
        ),
        ctx.pool.query(
          `SELECT COUNT(*)::int AS total_points,
                  COALESCE(SUM(size_bytes), 0)::bigint AS total_bytes,
                  COUNT(*) FILTER (WHERE verification IN ('integrity_ok','restore_tested'))::int AS verified_points
           FROM backup_recovery_points ${where ? `${where} AND status = 'available'` : `WHERE status = 'available'`}`,
          params
        ),
        ctx.pool.query(`SELECT COUNT(*)::int AS total_destinations FROM backup_destinations`),
      ]);
      const byStatus = {};
      for (const r of jobsRes.rows) byStatus[r.status] = r.count;
      res.json({
        stats: {
          jobs_by_status: byStatus,
          total_points: rpRes.rows[0]?.total_points || 0,
          verified_points: rpRes.rows[0]?.verified_points || 0,
          total_bytes: Number(rpRes.rows[0]?.total_bytes || 0),
          total_destinations: destRes.rows[0]?.total_destinations || 0,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/backups/destinations', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM backup_destinations ORDER BY created_at DESC');
      res.json({ destinations: rows.map(redactDestination) });
    } catch (err) {
      next(err);
    }
  });

  const saveDestination = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const { sealer, error } = backupSealer();
    if (!sealer) {
      return res.status(503).json({ error: `BACKUP_CREDENTIAL_KEY is required: ${error?.message}` });
    }

    const did = req.params.did || '';
    if (did && !isUuid(did)) return res.status(404).json({ error: 'destination not found' });

    try {
      const body = req.body || {};
      const name = String(body.name || '').trim();
      const kind = String(body.kind || '').trim();
      if (!name || name.length > 100) return res.status(400).json({ error: 'name is required (max 100 chars)' });
      if (!['s3', 'r2', 'b2', 'gcs', 'sftp', 'rest'].includes(kind)) {
        return res.status(400).json({ error: 'invalid destination kind' });
      }
      if (kind === 'sftp' && (!body.config?.known_hosts || !String(body.config.known_hosts).trim())) {
        return res.status(400).json({ error: 'sftp destination requires config.known_hosts' });
      }

      const id = did || newUuid();
      let existing = null;
      if (did) {
        const { rows } = await ctx.pool.query('SELECT * FROM backup_destinations WHERE id = $1', [did]);
        if (rows.length === 0) return res.status(404).json({ error: 'destination not found' });
        existing = rows[0];
      }

      let secretsObj = {};
      if (existing?.credentials_sealed) {
        secretsObj = JSON.parse(sealer.open(existing.credentials_sealed, id).toString('utf8'));
      }
      if (body.secrets && typeof body.secrets === 'object') {
        for (const [k, v] of Object.entries(body.secrets)) {
          if (v !== undefined && v !== null && v !== '' && v !== '********') {
            secretsObj[k] = String(v);
          }
        }
      }
      const credentialsSealed = sealer.seal(JSON.stringify(secretsObj), id);

      let repoPassSealed = existing?.repo_password_sealed || null;
      if (body.repo_password && String(body.repo_password).trim()) {
        repoPassSealed = sealer.seal(String(body.repo_password), id);
      } else if (!repoPassSealed) {
        return res.status(400).json({ error: 'repo_password is required for new backup destinations' });
      }

      if (body.is_default) {
        await ctx.pool.query('UPDATE backup_destinations SET is_default = false WHERE id <> $1', [id]);
      }

      const { rows } = await ctx.pool.query(
        `INSERT INTO backup_destinations(
           id, name, kind, config, credentials_sealed, repo_password_sealed,
           is_default, object_lock, created_by, created_at, updated_at
         ) VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,now(),now())
         ON CONFLICT (id) DO UPDATE SET
           name = EXCLUDED.name,
           kind = EXCLUDED.kind,
           config = EXCLUDED.config,
           credentials_sealed = EXCLUDED.credentials_sealed,
           repo_password_sealed = EXCLUDED.repo_password_sealed,
           is_default = EXCLUDED.is_default,
           object_lock = EXCLUDED.object_lock,
           updated_at = now()
         RETURNING *`,
        [
          id,
          name,
          kind,
          JSON.stringify(body.config || {}),
          credentialsSealed,
          repoPassSealed,
          Boolean(body.is_default),
          Boolean(body.object_lock),
          existing?.created_by || actorFromReq(req),
        ]
      );
      res.status(did ? 200 : 201).json(redactDestination(rows[0]));
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'destination name already exists' });
      next(err);
    }
  };

  router.post('/backups/destinations', requireAdmin, saveDestination);
  router.put('/backups/destinations/:did', requireAdmin, saveDestination);

  router.delete('/backups/destinations/:did', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.did)) return res.status(404).json({ error: 'destination not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM backup_destinations WHERE id = $1', [req.params.did]);
      if (rowCount === 0) return res.status(404).json({ error: 'destination not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/destinations/:did/test', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const did = req.params.did;
    const serverId = req.body?.server_id;
    if (!isUuid(did)) return res.status(404).json({ error: 'destination not found' });
    if (!isUuid(serverId)) return res.status(400).json({ error: 'server_id is required to test destination' });
    try {
      const { rows } = await ctx.pool.query('SELECT id FROM backup_destinations WHERE id = $1', [did]);
      if (rows.length === 0) return res.status(404).json({ error: 'destination not found' });
      const opRes = await createOperationRow(ctx.pool, {
        serverId,
        type: 'backup.init',
        params: { destination_id: did },
        timeoutSeconds: 300,
        requestedBy: `user:${actorFromReq(req)}`,
      });
      res.status(202).json({ operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  });

  // Policies
  router.get('/backups/policies', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM backup_policies ORDER BY created_at DESC');
      res.json({ policies: rows });
    } catch (err) {
      next(err);
    }
  });

  const savePolicy = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const pid = req.params.pid || '';
    if (pid && !isUuid(pid)) return res.status(404).json({ error: 'policy not found' });
    try {
      const b = req.body || {};
      const name = String(b.name || '').trim();
      const kind = String(b.kind || '');
      if (!name || name.length > 200) return res.status(400).json({ error: 'name is required' });
      if (!BACKUP_KINDS[kind]) return res.status(400).json({ error: 'unknown backup kind' });
      const destIds = Array.isArray(b.destination_ids) ? b.destination_ids.filter(isUuid) : [];
      if (destIds.length === 0) return res.status(400).json({ error: 'at least one destination_id is required' });

      const keepTotal =
        Number(b.keep_last ?? 3) +
        Number(b.keep_hourly ?? 0) +
        Number(b.keep_daily ?? 7) +
        Number(b.keep_weekly ?? 4) +
        Number(b.keep_monthly ?? 6) +
        Number(b.keep_yearly ?? 1);
      if (keepTotal <= 0) return res.status(400).json({ error: 'retention must keep at least one backup' });

      const id = pid || newUuid();
      const { rows } = await ctx.pool.query(
        `INSERT INTO backup_policies(
           id, name, description, kind, server_ids, group_ids, destination_ids,
           include_paths, exclude_paths, targets, schedule, schedule_time, timezone,
           window_minutes, max_concurrent, max_retries, retry_delay_minutes,
           bandwidth_kbps, priority, keep_last, keep_hourly, keep_daily, keep_weekly,
           keep_monthly, keep_yearly, verify_after, notify_on_failure, enabled, created_by, updated_at
         ) VALUES($1,$2,$3,$4,$5::uuid[],$6::uuid[],$7::uuid[],$8::text[],$9::text[],$10::text[],$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,now())
         ON CONFLICT (id) DO UPDATE SET
           name=EXCLUDED.name, description=EXCLUDED.description, kind=EXCLUDED.kind,
           server_ids=EXCLUDED.server_ids, group_ids=EXCLUDED.group_ids, destination_ids=EXCLUDED.destination_ids,
           include_paths=EXCLUDED.include_paths, exclude_paths=EXCLUDED.exclude_paths, targets=EXCLUDED.targets,
           schedule=EXCLUDED.schedule, schedule_time=EXCLUDED.schedule_time, timezone=EXCLUDED.timezone,
           window_minutes=EXCLUDED.window_minutes, max_concurrent=EXCLUDED.max_concurrent,
           max_retries=EXCLUDED.max_retries, retry_delay_minutes=EXCLUDED.retry_delay_minutes,
           bandwidth_kbps=EXCLUDED.bandwidth_kbps, priority=EXCLUDED.priority,
           keep_last=EXCLUDED.keep_last, keep_hourly=EXCLUDED.keep_hourly, keep_daily=EXCLUDED.keep_daily,
           keep_weekly=EXCLUDED.keep_weekly, keep_monthly=EXCLUDED.keep_monthly, keep_yearly=EXCLUDED.keep_yearly,
           verify_after=EXCLUDED.verify_after, notify_on_failure=EXCLUDED.notify_on_failure,
           enabled=EXCLUDED.enabled, updated_at=now()
         RETURNING *`,
        [
          id,
          name,
          String(b.description || ''),
          kind,
          (b.server_ids || []).filter(isUuid),
          (b.group_ids || []).filter(isUuid),
          destIds,
          b.include_paths || [],
          b.exclude_paths || [],
          b.targets || [],
          b.schedule || 'daily',
          b.schedule_time || '02:00',
          b.timezone || 'UTC',
          Number(b.window_minutes ?? 0),
          Number(b.max_concurrent ?? 2),
          Number(b.max_retries ?? 2),
          Number(b.retry_delay_minutes ?? 15),
          Number(b.bandwidth_kbps ?? 0),
          Number(b.priority ?? 5),
          Number(b.keep_last ?? 3),
          Number(b.keep_hourly ?? 0),
          Number(b.keep_daily ?? 7),
          Number(b.keep_weekly ?? 4),
          Number(b.keep_monthly ?? 6),
          Number(b.keep_yearly ?? 1),
          b.verify_after !== undefined ? Boolean(b.verify_after) : true,
          b.notify_on_failure !== undefined ? Boolean(b.notify_on_failure) : true,
          b.enabled !== undefined ? Boolean(b.enabled) : true,
          actorFromReq(req),
        ]
      );
      res.status(pid ? 200 : 201).json(rows[0]);
    } catch (err) {
      next(err);
    }
  };

  router.post('/backups/policies', requireAdmin, savePolicy);
  router.put('/backups/policies/:pid', requireAdmin, savePolicy);

  router.delete('/backups/policies/:pid', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'policy not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM backup_policies WHERE id = $1', [req.params.pid]);
      if (rowCount === 0) return res.status(404).json({ error: 'policy not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/policies/:pid/run', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'policy not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM backup_policies WHERE id = $1', [req.params.pid]);
      if (rows.length === 0) return res.status(404).json({ error: 'policy not found' });
      const pol = rows[0];
      const targetServers = await resolvePolicyTargets(ctx.pool, pol.server_ids, pol.group_ids);
      const jobs = [];
      const actor = actorFromReq(req);

      for (const sid of targetServers) {
        for (const did of pol.destination_ids) {
          const jobId = newUuid();
          const params = {
            job_id: jobId,
            kind: pol.kind,
            paths: pol.include_paths || [],
            excludes: pol.exclude_paths || [],
            targets: pol.targets || [],
            tags: ['hostkit', `policy:${pol.id}`],
            bandwidth_kbps: pol.bandwidth_kbps || 0,
            destination_id: did,
          };
          const { operation } = await createOperationRow(ctx.pool, {
            serverId: sid,
            type: 'backup.run',
            params: {
              job_id: jobId,
              kind: pol.kind,
              paths: pol.include_paths || [],
              excludes: pol.exclude_paths || [],
              targets: pol.targets || [],
              tags: ['hostkit'],
              bandwidth_kbps: pol.bandwidth_kbps || 0,
            },
            timeoutSeconds: 21600,
            requestedBy: `user:${actor}`,
          });
          const { rows: jrows } = await ctx.pool.query(
            `INSERT INTO backup_jobs(
               id, policy_id, server_id, destination_id, kind, trigger, status,
               priority, operation_id, params, requested_by, created_at
             ) VALUES($1,$2,$3,$4,$5,'manual','queued',$6,$7,$8::jsonb,$9,now())
             RETURNING *`,
            [jobId, pol.id, sid, did, pol.kind, pol.priority, operation.id, JSON.stringify(params), actor]
          );
          jobs.push(jrows[0]);
        }
      }

      res.status(202).json({ jobs });
    } catch (err) {
      next(err);
    }
  });

  // Jobs
  router.get('/backups/jobs', requireAdmin, async (req, res, next) => {
    try {
      const conds = [];
      const params = [];
      if (req.query.server_id && isUuid(req.query.server_id)) {
        params.push(String(req.query.server_id));
        conds.push(`server_id = $${params.length}`);
      }
      if (req.query.status) {
        params.push(String(req.query.status));
        conds.push(`status = $${params.length}`);
      }
      const limit = Math.min(200, Math.max(1, Number.parseInt(String(req.query.limit || '100'), 10) || 100));
      params.push(limit);
      const where = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
      const { rows } = await ctx.pool.query(
        `SELECT * FROM backup_jobs ${where} ORDER BY created_at DESC LIMIT $${params.length}`,
        params
      );
      res.json({ jobs: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/backups/jobs/:jid', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.jid)) return res.status(404).json({ error: 'backup job not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM backup_jobs WHERE id = $1', [req.params.jid]);
      if (rows.length === 0) return res.status(404).json({ error: 'backup job not found' });
      res.json({ job: rows[0] });
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/jobs/:jid/cancel', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.jid)) return res.status(404).json({ error: 'backup job not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE backup_jobs
         SET status = 'cancelled', finished_at = now()
         WHERE id = $1 AND status IN ('queued','running','verifying')
         RETURNING *`,
        [req.params.jid]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'backup job not found or already finished' });
      const job = rows[0];
      if (job.operation_id) {
        await ctx.pool.query(
          `UPDATE operation_jobs SET cancel_requested_at = COALESCE(cancel_requested_at, now()), cancel_requested_by = $1 WHERE id = $2`,
          [actorFromReq(req), job.operation_id]
        );
      }
      res.json({ ok: true, job });
    } catch (err) {
      next(err);
    }
  });

  // Recovery Points
  router.get('/backups/recovery-points', requireAdmin, async (req, res, next) => {
    try {
      const conds = [`status <> 'pruned'`];
      const params = [];
      if (req.query.server_id && isUuid(req.query.server_id)) {
        params.push(String(req.query.server_id));
        conds.push(`server_id = $${params.length}`);
      }
      const { rows } = await ctx.pool.query(
        `SELECT * FROM backup_recovery_points WHERE ${conds.join(' AND ')} ORDER BY created_at DESC LIMIT 200`,
        params
      );
      res.json({ recovery_points: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/recovery-points/:rid/lock', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.rid)) return res.status(404).json({ error: 'recovery point not found' });
    try {
      const locked = Boolean(req.body?.locked);
      const reason = locked ? String(req.body?.reason || '') : '';
      const { rows } = await ctx.pool.query(
        `UPDATE backup_recovery_points
         SET locked = $1, lock_reason = $2, locked_by = $3
         WHERE id = $4 RETURNING *`,
        [locked, reason, locked ? actorFromReq(req) : '', req.params.rid]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'recovery point not found' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/recovery-points/:rid/verify', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.rid)) return res.status(404).json({ error: 'recovery point not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM backup_recovery_points WHERE id = $1', [req.params.rid]);
      if (rows.length === 0) return res.status(404).json({ error: 'recovery point not found' });
      const rp = rows[0];
      const opRes = await createOperationRow(ctx.pool, {
        serverId: rp.server_id,
        type: 'backup.check',
        params: { destination_id: rp.destination_id, snapshot_id: rp.snapshot_id, read_data_percent: 10 },
        timeoutSeconds: 7200,
        requestedBy: `user:${actorFromReq(req)}`,
      });
      await ctx.pool.query('UPDATE backup_recovery_points SET verify_operation_id = $1 WHERE id = $2', [
        opRes.operation.id,
        rp.id,
      ]);
      res.status(202).json({ operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  });

  router.get('/backups/retention-preview', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        `SELECT id, policy_id, server_id, destination_id, snapshot_id, locked, verification, created_at
         FROM backup_recovery_points WHERE status = 'available' ORDER BY created_at DESC LIMIT 200`
      );
      res.json({ points: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/backups/notifications', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        'SELECT * FROM backup_notifications ORDER BY created_at DESC LIMIT 100'
      );
      res.json({ notifications: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/backups/notifications/read', requireAdmin, async (req, res, next) => {
    try {
      await ctx.pool.query('UPDATE backup_notifications SET read_at = now() WHERE read_at IS NULL');
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/backups', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'server not found' });
    try {
      const [jobs, rps] = await Promise.all([
        ctx.pool.query('SELECT * FROM backup_jobs WHERE server_id = $1 ORDER BY created_at DESC LIMIT 50', [req.params.id]),
        ctx.pool.query(
          `SELECT * FROM backup_recovery_points WHERE server_id = $1 AND status <> 'pruned' ORDER BY created_at DESC LIMIT 100`,
          [req.params.id]
        ),
      ]);
      res.json({ jobs: jobs.rows, recovery_points: rps.rows });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Restore & Restore Tests ----------------

  router.post('/servers/:id/backups/recovery-points/:rpId/restore', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const { id, rpId } = req.params;
    if (!isUuid(id) || !isUuid(rpId)) return res.status(404).json({ error: 'recovery point not found' });
    try {
      const { rows: rps } = await ctx.pool.query(
        `SELECT * FROM backup_recovery_points WHERE id = $1 AND server_id = $2 AND status = 'available'`,
        [rpId, id]
      );
      if (rps.length === 0) return res.status(404).json({ error: 'recovery point not found' });
      const rp = rps[0];
      const b = req.body || {};
      const targetServerId = b.target_server_id || rp.server_id;
      if (!isUuid(targetServerId)) return res.status(400).json({ error: 'invalid target_server_id' });
      const { rows: ts } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [targetServerId]);
      if (ts.length === 0) return res.status(400).json({ error: 'target server not found' });

      const mode = b.mode || 'alternate';
      let targetPath = b.target_path || '';
      if (mode === 'alternate' && !targetPath) {
        targetPath = `/restore/${new Date().toISOString().slice(0, 19).replace('T', '-').replace(/:/g, '')}`;
      }
      if (mode === 'original') {
        targetPath = '';
        if (!b.overwrite && !b.dry_run) {
          return res.status(400).json({ error: 'restoring to original paths requires overwrite confirmation' });
        }
      }

      const paths = Array.isArray(b.paths) ? b.paths : [];
      const targets = Array.isArray(b.targets) ? b.targets : [];
      const kind = ['postgres', 'mysql', 'docker_volume', 'config', 'directory', 'file', 'full'].includes(rp.kind)
        ? rp.kind
        : 'directory';
      const actor = actorFromReq(req);

      if (b.dry_run) {
        validateOperation('restore.preflight', {
          destination_id: rp.destination_id,
          snapshot_id: rp.snapshot_id,
          mode,
          target_path: targetPath,
          paths,
          size_bytes: Number(rp.size_bytes || 0),
          overwrite: Boolean(b.overwrite),
          kind,
        });
        const opRes = await createOperationRow(ctx.pool, {
          serverId: targetServerId,
          type: 'restore.preflight',
          params: {
            destination_id: rp.destination_id,
            snapshot_id: rp.snapshot_id,
            mode,
            target_path: targetPath,
            paths,
            size_bytes: Number(rp.size_bytes || 0),
            overwrite: Boolean(b.overwrite),
            kind,
          },
          timeoutSeconds: 300,
          requestedBy: `user:${actor}`,
        });
        return res.status(202).json({ operation: opRes.operation, dry_run: true });
      }

      const jobId = newUuid();
      const params = {
        job_id: jobId,
        destination_id: rp.destination_id,
        snapshot_id: rp.snapshot_id,
        kind,
        mode,
        target_path: targetPath,
        paths,
        targets,
        target_database: String(b.target_database || ''),
        overwrite: Boolean(b.overwrite),
      };
      try {
        validateOperation('restore.run', params);
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }

      const opRes = await createOperationRow(ctx.pool, {
        serverId: targetServerId,
        type: 'restore.run',
        params,
        timeoutSeconds: 21600,
        requestedBy: `user:${actor}`,
        idempotencyKey: `restore:${jobId}`,
      });

      const { rows: jrows } = await ctx.pool.query(
        `INSERT INTO restore_jobs(
           id, recovery_point_id, source_server_id, target_server_id, destination_id,
           snapshot_id, kind, mode, target_path, paths, targets, target_database,
           overwrite, operation_id, status, requested_by, confirmed_by, created_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text[],$11::text[],$12,$13,$14,'queued',$15,$15,now())
         RETURNING *`,
        [
          jobId,
          rp.id,
          rp.server_id,
          targetServerId,
          rp.destination_id,
          rp.snapshot_id,
          kind,
          mode,
          targetPath,
          paths,
          targets,
          String(b.target_database || ''),
          Boolean(b.overwrite),
          opRes.operation.id,
          actor,
        ]
      );

      res.status(202).json({ job: jrows[0], operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/backups/recovery-points/:rpId/test', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const { id, rpId } = req.params;
    if (!isUuid(id) || !isUuid(rpId)) return res.status(404).json({ error: 'recovery point not found' });
    try {
      const { rows: rps } = await ctx.pool.query(
        `SELECT * FROM backup_recovery_points WHERE id = $1 AND server_id = $2 AND status = 'available'`,
        [rpId, id]
      );
      if (rps.length === 0) return res.status(404).json({ error: 'recovery point not found' });
      const rp = rps[0];
      const testId = newUuid();
      const actor = actorFromReq(req);
      const ageSec = Math.max(0, Math.floor((Date.now() - new Date(rp.created_at).getTime()) / 1000));

      const opRes = await createOperationRow(ctx.pool, {
        serverId: rp.server_id,
        type: 'restore.test',
        params: {
          test_id: testId,
          destination_id: rp.destination_id,
          snapshot_id: rp.snapshot_id,
          kind: rp.kind,
          sandbox_dir: `/tmp/hostkit-restore-test-${testId.slice(0, 8)}`,
        },
        timeoutSeconds: 7200,
        requestedBy: `user:${actor}`,
        idempotencyKey: `restore-test:${testId}`,
      });

      const { rows: trows } = await ctx.pool.query(
        `INSERT INTO restore_tests(
           id, recovery_point_id, policy_id, server_id, destination_id,
           snapshot_id, kind, trigger, status, operation_id, backup_age_seconds, requested_by, created_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,'manual','queued',$8,$9,$10,now())
         RETURNING *`,
        [testId, rp.id, rp.policy_id, rp.server_id, rp.destination_id, rp.snapshot_id, rp.kind, opRes.operation.id, ageSec, actor]
      );

      res.status(202).json({ test: trows[0], operation: opRes.operation });
    } catch (err) {
      next(err);
    }
  });

  router.get('/restore/jobs', requireAdmin, async (req, res, next) => {
    try {
      const conds = [];
      const params = [];
      if (req.query.server_id && isUuid(req.query.server_id)) {
        params.push(String(req.query.server_id));
        conds.push(`(target_server_id = $${params.length} OR source_server_id = $${params.length})`);
      }
      if (req.query.status) {
        params.push(String(req.query.status));
        conds.push(`status = $${params.length}`);
      }
      const limit = Math.min(200, Math.max(1, Number.parseInt(String(req.query.limit || '100'), 10) || 100));
      params.push(limit);
      const where = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
      const { rows } = await ctx.pool.query(
        `SELECT * FROM restore_jobs ${where} ORDER BY created_at DESC LIMIT $${params.length}`,
        params
      );
      res.json({ jobs: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/restore/jobs/:jid', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.jid)) return res.status(404).json({ error: 'restore job not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM restore_jobs WHERE id = $1', [req.params.jid]);
      if (rows.length === 0) return res.status(404).json({ error: 'restore job not found' });
      const job = rows[0];
      const out = { job };
      if (job.operation_id) {
        const { rows: ops } = await ctx.pool.query('SELECT * FROM operation_jobs WHERE id = $1', [job.operation_id]);
        if (ops.length > 0) out.operation = ops[0];
      }
      res.json(out);
    } catch (err) {
      next(err);
    }
  });

  router.post('/restore/jobs/:jid/cancel', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.jid)) return res.status(404).json({ error: 'restore job not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE restore_jobs SET status = 'cancelled', finished_at = now()
         WHERE id = $1 AND status IN ('queued','running') RETURNING *`,
        [req.params.jid]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'restore job not found or already finished' });
      if (rows[0].operation_id) {
        await ctx.pool.query(
          `UPDATE operation_jobs SET cancel_requested_at = COALESCE(cancel_requested_at, now()), cancel_requested_by = $1 WHERE id = $2`,
          [actorFromReq(req), rows[0].operation_id]
        );
      }
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/restore/tests', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM restore_tests ORDER BY created_at DESC LIMIT 100');
      res.json({ tests: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/backups/policies/restore-test-intervals', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        'SELECT id, name, restore_test_interval_days FROM backup_policies ORDER BY name'
      );
      res.json({ policies: rows });
    } catch (err) {
      next(err);
    }
  });

  router.put('/backups/policies/:pid/restore-test-interval', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'policy not found' });
    try {
      const days = Number(req.body?.days ?? 0);
      if (!Number.isInteger(days) || days < 0 || days > 365) {
        return res.status(400).json({ error: 'days must be between 0 and 365' });
      }
      const { rows } = await ctx.pool.query(
        'UPDATE backup_policies SET restore_test_interval_days = $1, updated_at = now() WHERE id = $2 RETURNING id, name, restore_test_interval_days',
        [days, req.params.pid]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'policy not found' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Disaster Recovery ----------------

  router.get('/disaster-recovery/hub', requireAdmin, async (req, res, next) => {
    try {
      const [plansRes, runsRes, testsRes] = await Promise.all([
        ctx.pool.query('SELECT COUNT(*)::int AS total_plans FROM recovery_plans'),
        ctx.pool.query(
          `SELECT COUNT(*)::int AS total_runs,
                  COUNT(*) FILTER (WHERE status = 'passed')::int AS passed_runs,
                  MAX(started_at) AS last_run_at
           FROM recovery_runs`
        ),
        ctx.pool.query(
          `SELECT COUNT(*) FILTER (WHERE status = 'passed')::int AS passed_tests,
                  COUNT(*) FILTER (WHERE status = 'failed')::int AS failed_tests
           FROM restore_tests`
        ),
      ]);
      res.json({
        total_plans: plansRes.rows[0]?.total_plans || 0,
        total_runs: runsRes.rows[0]?.total_runs || 0,
        passed_runs: runsRes.rows[0]?.passed_runs || 0,
        last_run_at: runsRes.rows[0]?.last_run_at || null,
        passed_restore_tests: testsRes.rows[0]?.passed_tests || 0,
        failed_restore_tests: testsRes.rows[0]?.failed_tests || 0,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/disaster-recovery/plans', requireAdmin, async (req, res, next) => {
    try {
      const [plans, runs] = await Promise.all([
        ctx.pool.query('SELECT * FROM recovery_plans ORDER BY priority ASC, name ASC'),
        ctx.pool.query('SELECT * FROM recovery_runs ORDER BY started_at DESC LIMIT 50'),
      ]);
      res.json({ plans: plans.rows, runs: runs.rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/disaster-recovery/plans/:pid', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'plan not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM recovery_plans WHERE id = $1', [req.params.pid]);
      if (rows.length === 0) return res.status(404).json({ error: 'plan not found' });
      const { rows: runs } = await ctx.pool.query(
        'SELECT * FROM recovery_runs WHERE plan_id = $1 ORDER BY started_at DESC LIMIT 50',
        [req.params.pid]
      );
      res.json({ plan: rows[0], runs });
    } catch (err) {
      next(err);
    }
  });

  const savePlan = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const pid = req.params.pid || '';
    if (pid && !isUuid(pid)) return res.status(404).json({ error: 'plan not found' });
    try {
      const b = req.body || {};
      const name = String(b.name || '').trim();
      const tier = b.tier || 'tier2';
      if (!name || name.length > 200 || !['tier1', 'tier2', 'tier3'].includes(tier)) {
        return res.status(400).json({ error: 'name and tier (tier1-3) are required' });
      }
      const steps = Array.isArray(b.steps) ? b.steps : [];
      const contacts = Array.isArray(b.contacts) ? b.contacts : [];
      const id = pid || newUuid();

      const { rows } = await ctx.pool.query(
        `INSERT INTO recovery_plans(
           id, name, description, tier, server_ids, group_ids,
           rpo_minutes, rto_minutes, priority, depends_on, steps, contacts, notes, created_by, updated_at
         ) VALUES($1,$2,$3,$4,$5::uuid[],$6::uuid[],$7,$8,$9,$10::uuid[],$11::jsonb,$12::jsonb,$13,$14,now())
         ON CONFLICT (id) DO UPDATE SET
           name=EXCLUDED.name, description=EXCLUDED.description, tier=EXCLUDED.tier,
           server_ids=EXCLUDED.server_ids, group_ids=EXCLUDED.group_ids,
           rpo_minutes=EXCLUDED.rpo_minutes, rto_minutes=EXCLUDED.rto_minutes,
           priority=EXCLUDED.priority, depends_on=EXCLUDED.depends_on,
           steps=EXCLUDED.steps, contacts=EXCLUDED.contacts, notes=EXCLUDED.notes, updated_at=now()
         RETURNING *`,
        [
          id,
          name,
          String(b.description || ''),
          tier,
          (b.server_ids || []).filter(isUuid),
          (b.group_ids || []).filter(isUuid),
          Math.max(1, Number(b.rpo_minutes ?? 1440)),
          Math.max(1, Number(b.rto_minutes ?? 240)),
          Math.min(100, Math.max(1, Number(b.priority ?? 5))),
          (b.depends_on || []).filter(isUuid),
          JSON.stringify(steps),
          JSON.stringify(contacts),
          String(b.notes || ''),
          actorFromReq(req),
        ]
      );
      res.status(pid ? 200 : 201).json(rows[0]);
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'a plan with this name already exists' });
      next(err);
    }
  };

  router.post('/disaster-recovery/plans', requireAdmin, savePlan);
  router.put('/disaster-recovery/plans/:pid', requireAdmin, savePlan);

  router.delete('/disaster-recovery/plans/:pid', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'plan not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM recovery_plans WHERE id = $1', [req.params.pid]);
      if (rowCount === 0) return res.status(404).json({ error: 'plan not found' });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/disaster-recovery/plans/:pid/runs', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.pid)) return res.status(404).json({ error: 'plan not found' });
    try {
      const kind = String(req.body?.kind || '');
      if (kind !== 'drill' && kind !== 'incident') {
        return res.status(400).json({ error: 'kind must be drill or incident' });
      }
      const { rows: plans } = await ctx.pool.query('SELECT * FROM recovery_plans WHERE id = $1', [req.params.pid]);
      if (plans.length === 0) return res.status(404).json({ error: 'plan not found' });
      const plan = plans[0];
      const runSteps = (plan.steps || []).map((s) => ({
        title: s.title || '',
        detail: s.detail || '',
        done: false,
        done_at: null,
        done_by: '',
        note: '',
      }));

      const { rows } = await ctx.pool.query(
        `INSERT INTO recovery_runs(id, plan_id, kind, status, steps, rto_minutes, rpo_minutes, started_by, started_at)
         VALUES($1,$2,$3,'running',$4::jsonb,$5,$6,$7,now())
         RETURNING *`,
        [newUuid(), plan.id, kind, JSON.stringify(runSteps), plan.rto_minutes, plan.rpo_minutes, actorFromReq(req)]
      );
      res.status(201).json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.get('/disaster-recovery/runs/:runId', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.runId)) return res.status(404).json({ error: 'run not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM recovery_runs WHERE id = $1', [req.params.runId]);
      if (rows.length === 0) return res.status(404).json({ error: 'run not found' });
      const run = rows[0];
      const { rows: plans } = await ctx.pool.query('SELECT * FROM recovery_plans WHERE id = $1', [run.plan_id]);
      res.json({ run, plan: plans[0] || null });
    } catch (err) {
      next(err);
    }
  });

  router.post('/disaster-recovery/runs/:runId/steps/:stepIdx', requireAdmin, async (req, res, next) => {
    const { runId, stepIdx } = req.params;
    const idx = Number.parseInt(stepIdx, 10);
    if (!isUuid(runId) || !Number.isInteger(idx) || idx < 0) {
      return res.status(400).json({ error: 'invalid run or step index' });
    }
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM recovery_runs WHERE id = $1', [runId]);
      if (rows.length === 0) return res.status(404).json({ error: 'run not found' });
      const run = rows[0];
      if (run.status !== 'running') return res.status(409).json({ error: 'run is finished' });
      const steps = Array.isArray(run.steps) ? [...run.steps] : [];
      if (idx >= steps.length) return res.status(404).json({ error: 'step not found' });

      const done = Boolean(req.body?.done);
      const note = String(req.body?.note || '').slice(0, 2000);
      steps[idx] = {
        ...steps[idx],
        done,
        done_at: done ? new Date().toISOString() : null,
        done_by: done ? actorFromReq(req) : '',
        note,
      };
      const { rows: updated } = await ctx.pool.query(
        'UPDATE recovery_runs SET steps = $1::jsonb WHERE id = $2 RETURNING *',
        [JSON.stringify(steps), runId]
      );
      res.json(updated[0]);
    } catch (err) {
      next(err);
    }
  });

  router.post('/disaster-recovery/runs/:runId/finish', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.runId)) return res.status(404).json({ error: 'run not found' });
    try {
      const status = String(req.body?.status || '');
      if (!['passed', 'failed', 'aborted'].includes(status)) {
        return res.status(400).json({ error: 'status must be passed, failed or aborted' });
      }
      const notes = String(req.body?.notes || '');
      const { rows } = await ctx.pool.query(
        `UPDATE recovery_runs
         SET status = $1, notes = $2, finished_at = now(),
             duration_seconds = EXTRACT(EPOCH FROM (now() - started_at))::int
         WHERE id = $3 AND status = 'running'
         RETURNING *`,
        [status, notes, req.params.runId]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'run not found or already finished' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.get('/disaster-recovery/runs/:runId/export', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.runId)) return res.status(404).json({ error: 'run not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM recovery_runs WHERE id = $1', [req.params.runId]);
      if (rows.length === 0) return res.status(404).json({ error: 'run not found' });
      const run = rows[0];
      const { rows: plans } = await ctx.pool.query('SELECT name FROM recovery_plans WHERE id = $1', [run.plan_id]);
      const planName = plans[0]?.name || 'Recovery plan';
      const steps = Array.isArray(run.steps) ? run.steps : [];
      const done = steps.filter((s) => s.done).length;
      const lines = [
        `# ${planName} — ${run.kind} report`,
        '',
        `- **Status:** ${run.status}`,
        `- **Started:** ${new Date(run.started_at).toISOString()} by ${run.started_by}`,
      ];
      if (run.finished_at) lines.push(`- **Finished:** ${new Date(run.finished_at).toISOString()}`);
      lines.push(`- **RTO target:** ${run.rto_minutes} min`);
      lines.push(`- **RPO target:** ${run.rpo_minutes} min`);
      lines.push('', `## Steps (${done}/${steps.length} complete)`, '', '| # | Step | Done | Time | By | Note |', '|---|---|---|---|---|---|');
      steps.forEach((s, i) => {
        lines.push(`| ${i + 1} | ${s.title || ''} | ${s.done ? 'yes' : 'no'} | ${s.done_at || ''} | ${s.done_by || ''} | ${(s.note || '').replace(/\|/g, '\\|').replace(/\n/g, ' ')} |`);
      });
      if (run.notes) {
        lines.push('', '## Notes', '', run.notes);
      }
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="runbook-${run.id.slice(0, 8)}.md"`);
      res.send(lines.join('\n') + '\n');
    } catch (err) {
      next(err);
    }
  });

  return router;
}
