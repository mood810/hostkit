import { Router } from 'express';
import { withTransaction } from '../db/pool.js';
import { actorFromReq, auditEvent, requireRole } from '../middleware/auth.js';
import { isUuid, newUuid } from '../utils/crypto.js';
import { validateOperation } from '../utils/operations.js';

export const MAINTENANCE_KINDS = [
  { kind: 'reboot', title: 'Scheduled reboot', description: 'Reboots the server and waits until the agent reconnects with a new boot time.', available: true },
  { kind: 'os_updates', title: 'Operating system updates', description: 'Upgrades all packages (or the listed ones) with the server package manager.', available: true },
  { kind: 'service_restart', title: 'Service restart', description: 'Restarts a systemd service.', available: true },
  { kind: 'docker_update', title: 'Docker update', description: 'Pulls the latest version of an image and optionally restarts a container.', available: true },
  { kind: 'disk_cleanup', title: 'Disk cleanup', description: 'Cleans the package cache, vacuums old journal logs and optionally prunes unused Docker data.', available: true },
  { kind: 'backup', title: 'Backup creation', description: 'Runs a backup policy and waits for it before other steps run.', available: true },
  { kind: 'health_check', title: 'Health check', description: 'Checks that the agent answers and the server reports online.', available: true },
  { kind: 'custom', title: 'Custom approved operation', description: 'Runs any allowlisted agent operation with validated parameters.', available: true },
];

export function expandMaintenanceStep(step, title) {
  const kind = String(step?.kind || '');
  const reason = `Maintenance: ${title}`.slice(0, 200);
  const actions = [];
  switch (kind) {
    case 'reboot':
      actions.push({ label: 'Reboot', type: 'system.reboot', params: { delay_seconds: 0, reason }, verify: 'reboot' });
      break;
    case 'os_updates':
      actions.push({
        label: 'Operating system updates',
        type: 'package.upgrade',
        params: { packages: Array.isArray(step.packages) ? step.packages : [] },
      });
      break;
    case 'service_restart':
      if (!step.unit || !String(step.unit).trim()) throw new Error('service restart needs a service name');
      actions.push({ label: `Restart ${step.unit}`, type: 'service.action', params: { unit: step.unit, action: 'restart' } });
      break;
    case 'docker_update':
      if (!step.image || !String(step.image).trim()) throw new Error('docker update needs an image');
      actions.push({ label: `Pull ${step.image}`, type: 'docker.image_pull', params: { image: step.image } });
      if (step.container && String(step.container).trim()) {
        actions.push({
          label: `Restart container ${step.container}`,
          type: 'docker.action',
          params: { id: step.container, action: 'restart' },
        });
      }
      break;
    case 'disk_cleanup':
      actions.push({
        label: 'Disk cleanup',
        type: 'system.disk_cleanup',
        params: {
          journal_days: step.journal_days || 14,
          package_cache: true,
          docker_prune: Boolean(step.docker_prune),
        },
      });
      break;
    case 'health_check':
      actions.push({ label: 'Health check', type: 'agent.ping', params: {}, verify: 'health' });
      break;
    case 'backup':
      if (!step.operation || !String(step.operation).trim()) throw new Error('backup step needs a backup policy');
      return [{ label: `Backup (policy ${step.operation})`, type: 'backup.policy', params: { policy_id: step.operation }, verify: 'backup' }];
    case 'custom':
      if (!step.operation) throw new Error('custom step needs an operation type');
      actions.push({ label: step.operation, type: step.operation, params: step.params || {} });
      break;
    default:
      throw new Error(`unknown step kind "${kind}"`);
  }

  for (const act of actions) {
    const { request } = validateOperation(act.type, act.params, 0);
    act.params = request.params;
  }
  return actions;
}

export function computeOccurrences(win, fromDate, toDate, limit = 50) {
  const start = new Date(win.starts_at);
  const end = new Date(win.ends_at);
  const durationMs = end.getTime() - start.getTime();
  if (durationMs <= 0) return [];
  const until = win.recurrence_until ? new Date(win.recurrence_until) : null;
  const rec = win.recurrence || 'none';
  const out = [];

  for (let k = 0; k < 500 && out.length < limit; k += 1) {
    if (rec === 'none' && k > 0) break;
    const occStart = new Date(start);
    if (rec === 'daily') occStart.setUTCDate(occStart.getUTCDate() + k);
    else if (rec === 'weekly') occStart.setUTCDate(occStart.getUTCDate() + 7 * k);
    else if (rec === 'monthly') occStart.setUTCMonth(occStart.getUTCMonth() + k);

    if (until && occStart > until) break;
    if (occStart >= toDate) break;
    const occEnd = new Date(occStart.getTime() + durationMs);
    if (occEnd > fromDate) {
      out.push({ start: occStart.toISOString(), end: occEnd.toISOString() });
    }
  }
  return out;
}

export function createMaintenanceRouter(ctx, requireAdmin) {
  const router = Router();

  router.get('/maintenance/kinds', requireAdmin, (req, res) => {
    res.json({ kinds: MAINTENANCE_KINDS });
  });

  // Server Groups
  router.get('/server-groups', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        `SELECT g.*,
                COALESCE(ARRAY(SELECT m.server_id FROM server_group_members m WHERE m.group_id = g.id), '{}') AS server_ids
         FROM server_groups g ORDER BY LOWER(g.name) ASC`
      );
      res.json({ groups: rows });
    } catch (err) {
      next(err);
    }
  });

  const saveGroup = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const gid = req.params.gid || '';
    if (gid && !isUuid(gid)) return res.status(404).json({ error: 'group not found' });
    try {
      const b = req.body || {};
      const name = String(b.name || '').trim();
      if (!name || name.length > 100) return res.status(422).json({ error: 'name must be 1-100 characters' });
      const serverIds = [...new Set((Array.isArray(b.server_ids) ? b.server_ids : []).filter(isUuid))];
      const id = gid || newUuid();

      const group = await withTransaction(ctx.pool, async (client) => {
        if (gid) {
          const { rowCount } = await client.query(
            'UPDATE server_groups SET name = $1, description = $2, updated_at = now() WHERE id = $3',
            [name, String(b.description || '').trim(), gid]
          );
          if (rowCount === 0) return null;
        } else {
          await client.query(
            'INSERT INTO server_groups(id, name, description, created_at, updated_at) VALUES($1,$2,$3,now(),now())',
            [id, name, String(b.description || '').trim()]
          );
        }
        await client.query('DELETE FROM server_group_members WHERE group_id = $1', [id]);
        for (const sid of serverIds) {
          await client.query(
            'INSERT INTO server_group_members(group_id, server_id) VALUES($1,$2) ON CONFLICT DO NOTHING',
            [id, sid]
          );
        }
        const { rows } = await client.query('SELECT * FROM server_groups WHERE id = $1', [id]);
        return { ...rows[0], server_ids: serverIds };
      });

      if (!group) return res.status(404).json({ error: 'group not found' });
      await auditEvent(ctx.pool, req, 'server_group.saved', null, { group_id: group.id, name: group.name });
      res.json(group);
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'a group with this name already exists' });
      next(err);
    }
  };

  router.post('/server-groups', requireAdmin, saveGroup);
  router.put('/server-groups/:gid', requireAdmin, saveGroup);

  router.delete('/server-groups/:gid', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.gid)) return res.status(404).json({ error: 'group not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM server_groups WHERE id = $1', [req.params.gid]);
      if (rowCount === 0) return res.status(404).json({ error: 'group not found' });
      await auditEvent(ctx.pool, req, 'server_group.deleted', null, { group_id: req.params.gid });
      res.json({ deleted: true });
    } catch (err) {
      next(err);
    }
  });

  // Maintenance Windows
  router.get('/maintenance/windows', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM maintenance_windows ORDER BY starts_at DESC');
      res.json({ windows: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/maintenance/windows/:wid', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.wid)) return res.status(404).json({ error: 'window not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM maintenance_windows WHERE id = $1', [req.params.wid]);
      if (rows.length === 0) return res.status(404).json({ error: 'window not found' });
      const { rows: runs } = await ctx.pool.query(
        'SELECT * FROM maintenance_runs WHERE window_id = $1 ORDER BY occurrence_start DESC LIMIT 20',
        [req.params.wid]
      );
      res.json({ window: rows[0], runs });
    } catch (err) {
      next(err);
    }
  });

  function validateWindowPayload(b) {
    const title = String(b.title || '').trim();
    if (!title || title.length > 200) return { error: 'title is required (max 200 chars)' };
    const startRaw = b.starts_at || b.start;
    const endRaw = b.ends_at || b.end;
    const startsAt = new Date(startRaw);
    const endsAt = new Date(endRaw);
    if (Number.isNaN(startsAt.getTime()) || Number.isNaN(endsAt.getTime()) || endsAt <= startsAt) {
      return { error: 'valid start and end times (end > start) are required' };
    }
    const recurrence = b.recurrence || 'none';
    if (!['none', 'daily', 'weekly', 'monthly'].includes(recurrence)) {
      return { error: 'recurrence must be none, daily, weekly or monthly' };
    }
    const steps = Array.isArray(b.steps) ? b.steps : [];
    if (steps.length === 0 || steps.length > 20) {
      return { error: 'between 1 and 20 steps are required' };
    }
    for (let i = 0; i < steps.length; i += 1) {
      try {
        expandMaintenanceStep(steps[i], title);
      } catch (err) {
        return { error: `step ${i + 1}: ${err.message}` };
      }
    }
    return {
      value: {
        title,
        description: String(b.description || ''),
        procedure: String(b.procedure || ''),
        timezone: String(b.timezone || 'UTC'),
        startsAt,
        endsAt,
        recurrence,
        recurrenceUntil: b.recurrence_until || b.until ? new Date(b.recurrence_until || b.until) : null,
        serverIds: (Array.isArray(b.server_ids) ? b.server_ids : []).filter(isUuid),
        groupIds: (Array.isArray(b.group_ids) ? b.group_ids : []).filter(isUuid),
        responsible: Array.isArray(b.responsible) ? b.responsible.map(String) : [],
        steps,
        suppressAlerts: b.suppress_alerts !== undefined ? Boolean(b.suppress_alerts) : true,
        notifyBeforeMinutes: Math.min(10080, Math.max(0, Number(b.notify_before_minutes ?? 60))),
      },
    };
  }

  router.post('/maintenance/preview', requireAdmin, (req, res) => {
    const parsed = validateWindowPayload(req.body || {});
    if (parsed.error) return res.status(422).json({ error: parsed.error });
    const v = parsed.value;
    const from = new Date();
    const to = new Date(from.getTime() + 90 * 24 * 60 * 60 * 1000);
    const occurrences = computeOccurrences(
      { starts_at: v.startsAt, ends_at: v.endsAt, recurrence: v.recurrence, recurrence_until: v.recurrenceUntil },
      from,
      to,
      10
    );
    res.json({ occurrences });
  });

  const saveWindow = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const wid = req.params.wid || '';
    if (wid && !isUuid(wid)) return res.status(404).json({ error: 'window not found' });
    const parsed = validateWindowPayload(req.body || {});
    if (parsed.error) return res.status(422).json({ error: parsed.error });
    const v = parsed.value;

    try {
      const id = wid || newUuid();
      const { rows } = await ctx.pool.query(
        `INSERT INTO maintenance_windows(
           id, title, description, procedure, timezone, starts_at, ends_at,
           recurrence, recurrence_until, server_ids, group_ids, responsible,
           steps, suppress_alerts, notify_before_minutes, status, created_by, updated_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::uuid[],$11::uuid[],$12::text[],$13::jsonb,$14,$15,'scheduled',$16,now())
         ON CONFLICT (id) DO UPDATE SET
           title=EXCLUDED.title, description=EXCLUDED.description, procedure=EXCLUDED.procedure,
           timezone=EXCLUDED.timezone, starts_at=EXCLUDED.starts_at, ends_at=EXCLUDED.ends_at,
           recurrence=EXCLUDED.recurrence, recurrence_until=EXCLUDED.recurrence_until,
           server_ids=EXCLUDED.server_ids, group_ids=EXCLUDED.group_ids, responsible=EXCLUDED.responsible,
           steps=EXCLUDED.steps, suppress_alerts=EXCLUDED.suppress_alerts,
           notify_before_minutes=EXCLUDED.notify_before_minutes, updated_at=now()
         RETURNING *`,
        [
          id,
          v.title,
          v.description,
          v.procedure,
          v.timezone,
          v.startsAt,
          v.endsAt,
          v.recurrence,
          v.recurrenceUntil,
          v.serverIds,
          v.groupIds,
          v.responsible,
          JSON.stringify(v.steps),
          v.suppressAlerts,
          v.notifyBeforeMinutes,
          actorFromReq(req),
        ]
      );
      res.status(wid ? 200 : 201).json(rows[0]);
    } catch (err) {
      next(err);
    }
  };

  router.post('/maintenance/windows', requireAdmin, saveWindow);
  router.put('/maintenance/windows/:wid', requireAdmin, saveWindow);

  router.post('/maintenance/windows/:wid/cancel', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.wid)) return res.status(404).json({ error: 'window not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE maintenance_windows SET status = 'cancelled', updated_at = now() WHERE id = $1 RETURNING *`,
        [req.params.wid]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'window not found' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.delete('/maintenance/windows/:wid', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.wid)) return res.status(404).json({ error: 'window not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM maintenance_windows WHERE id = $1', [req.params.wid]);
      if (rowCount === 0) return res.status(404).json({ error: 'window not found' });
      res.json({ deleted: true });
    } catch (err) {
      next(err);
    }
  });

  // Runs
  router.get('/maintenance/runs', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM maintenance_runs ORDER BY started_at DESC LIMIT 100');
      res.json({ runs: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/maintenance/runs/:rid', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.rid)) return res.status(404).json({ error: 'run not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM maintenance_runs WHERE id = $1', [req.params.rid]);
      if (rows.length === 0) return res.status(404).json({ error: 'run not found' });
      const { rows: steps } = await ctx.pool.query(
        'SELECT * FROM maintenance_run_steps WHERE run_id = $1 ORDER BY server_id, step_index',
        [req.params.rid]
      );
      res.json({ run: rows[0], steps });
    } catch (err) {
      next(err);
    }
  });

  router.post('/maintenance/runs/:rid/abort', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    if (!isUuid(req.params.rid)) return res.status(404).json({ error: 'run not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE maintenance_runs SET status = 'cancelled', finished_at = now(), message = $1
         WHERE id = $2 AND status = 'running' RETURNING *`,
        [`aborted by ${actorFromReq(req)}`, req.params.rid]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'run not found or already finished' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.get('/maintenance/calendar', requireAdmin, async (req, res, next) => {
    try {
      const from = req.query.from ? new Date(String(req.query.from)) : new Date();
      const to = req.query.to ? new Date(String(req.query.to)) : new Date(from.getTime() + 30 * 24 * 60 * 60 * 1000);
      const { rows } = await ctx.pool.query(`SELECT * FROM maintenance_windows WHERE status = 'scheduled'`);
      const events = [];
      for (const w of rows) {
        for (const occ of computeOccurrences(w, from, to, 20)) {
          events.push({
            window_id: w.id,
            title: w.title,
            start: occ.start,
            end: occ.end,
            suppress_alerts: w.suppress_alerts,
            server_ids: w.server_ids,
            group_ids: w.group_ids,
          });
        }
      }
      events.sort((a, b) => a.start.localeCompare(b.start));
      res.json({ events });
    } catch (err) {
      next(err);
    }
  });

  router.get('/maintenance/notifications', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        'SELECT * FROM maintenance_notifications ORDER BY created_at DESC LIMIT 100'
      );
      res.json({ notifications: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/maintenance/notifications/read', requireAdmin, async (req, res, next) => {
    try {
      await ctx.pool.query('UPDATE maintenance_notifications SET read_at = now() WHERE read_at IS NULL');
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/maintenance', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const [windowsRes, runsRes] = await Promise.all([
        ctx.pool.query(
          `SELECT DISTINCT w.*
           FROM maintenance_windows w
           LEFT JOIN server_group_members m ON m.server_id = $1
           WHERE $1 = ANY(w.server_ids) OR m.group_id = ANY(w.group_ids)
           ORDER BY w.starts_at DESC`,
          [id]
        ),
        ctx.pool.query(
          `SELECT * FROM maintenance_runs WHERE $1 = ANY(server_ids) ORDER BY started_at DESC LIMIT 30`,
          [id]
        ),
      ]);
      res.json({ windows: windowsRes.rows, runs: runsRes.rows });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
