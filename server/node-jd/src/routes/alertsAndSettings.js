import { Router } from 'express';
import { actorFromReq, auditEvent, requireRole } from '../middleware/auth.js';
import { constantEqual, isUuid, newUuid } from '../utils/crypto.js';
import { mergeSmtpConfig, parseRecipients, sendMail, smtpConfigFromEnv } from '../utils/mailer.js';
import { planHistory, queryHistoryMetrics } from '../utils/storeHelpers.js';

const SETTING_KEY_RE = /^[a-z][a-z0-9_]{0,39}$/;
const COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const BULK_TAG_RE = /^[A-Za-z0-9._:-]{1,40}$/;
const VALID_ENVS = ['production', 'staging', 'development', 'testing'];
const VALID_ROLES = ['mail', 'storage', 'database', 'application', 'api', 'web', 'worker', 'general'];
const VALID_METRICS = [
  'cpu', 'memory', 'disk', 'agent_offline', 'backup_failure', 'restore_failure',
  'maintenance_failure', 'disk_health', 'network', 'service_failure', 'certificate_expiry',
];
const OBS_HEALTH_PATHS = {
  prometheus: '/-/healthy',
  grafana: '/api/health',
  loki: '/ready',
  alertmanager: '/-/healthy',
  opentelemetry: '/',
  alloy: '/-/ready',
  node_exporter: '/metrics',
  cadvisor: '/healthz',
};

const SECRET_MASK = '********';
const CHANNEL_SECRET_KEYS = {
  telegram: ['bot_token'],
  discord: ['webhook_url'],
  slack: ['webhook_url'],
  webhook: ['webhook_url'],
  pagerduty: ['routing_key'],
  email: [],
};

const GLOBAL_SETTING_BOUNDS = {
  general: [['heartbeat_timeout_sec', 10, 3600], ['telemetry_retention_days', 1, 3650]],
  security: [['session_timeout_minutes', 5, 43200]],
  agent_management: [['telemetry_interval_seconds', 5, 3600]],
  monitoring_defaults: [
    ['cpu_alert_percent', 1, 100],
    ['memory_alert_percent', 1, 100],
    ['disk_alert_percent', 1, 100],
    ['raw_retention_days', 1, 90],
  ],
  alert_policies: [['escalate_after_minutes', 1, 1440], ['max_escalation_level', 1, 10]],
  backup_defaults: [['retention_days', 1, 3650]],
  maintenance_defaults: [['window_minutes', 5, 1440]],
  ssh: [['default_port', 1, 65535], ['session_timeout_minutes', 1, 1440], ['max_sessions', 1, 50]],
  operation_policies: [['default_timeout_seconds', 10, 86400], ['max_concurrent_per_server', 1, 20]],
  audit: [['retention_days', 30, 3650]],
};

function validHttpUrl(u) {
  try {
    const parsed = new URL(u);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export async function sendGlobalNotification(channel, title, message, severity = 'info') {
  const cfg = channel.config_json || {};
  const text = `[${String(severity).toUpperCase()}] ${title}\n${message}`;
  let target = '';
  let payload = null;

  switch (channel.type) {
    case 'slack':
      target = cfg.webhook_url || '';
      payload = { text };
      break;
    case 'discord':
      target = cfg.webhook_url || '';
      payload = { content: text };
      break;
    case 'webhook':
      target = cfg.webhook_url || '';
      payload = { title, message, severity, sent_at: new Date().toISOString() };
      break;
    case 'telegram':
      target = `https://api.telegram.org/bot${cfg.bot_token || ''}/sendMessage`;
      payload = { chat_id: cfg.chat_id || '', text };
      break;
    case 'email': {
      const override = {
        host: cfg.smtp_host || '',
        username: cfg.smtp_user || '',
        password: cfg.smtp_password || '',
        from: cfg.from || '',
        port: cfg.smtp_port ? Number.parseInt(cfg.smtp_port, 10) : 0,
        secure: cfg.smtp_secure !== undefined ? ['true', '1', 'yes'].includes(String(cfg.smtp_secure).toLowerCase()) : undefined,
      };
      const merged = mergeSmtpConfig(smtpConfigFromEnv(), override);
      await sendMail(merged, parseRecipients(cfg.to || ''), `[HostKit] ${title}`, text);
      return { statusCode: 0 };
    }
    default:
      throw new Error('unsupported channel type');
  }

  if (!validHttpUrl(target)) throw new Error('channel URL is not configured');
  const resp = await fetch(target, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'HostKit' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10_000),
  });
  if (!resp.ok) {
    const err = new Error(`provider responded with HTTP ${resp.status}`);
    err.statusCode = resp.status;
    throw err;
  }
  return { statusCode: resp.status };
}

export async function sendServerChannelNotification(ch, title, message, alert, resolved = false) {
  const cfg = ch.config || {};
  const text = `[${String(alert.severity || 'info').toUpperCase()}] ${title}\n${message}`;
  let target = '';
  let payload = null;

  switch (ch.type) {
    case 'telegram':
      target = `https://api.telegram.org/bot${cfg.bot_token || ''}/sendMessage`;
      payload = { chat_id: cfg.chat_id || '', text };
      break;
    case 'discord': {
      const color = resolved ? 0x22c55e : alert.severity === 'critical' ? 0xef4444 : 0xf59e0b;
      target = cfg.webhook_url || '';
      payload = { embeds: [{ title, description: message, color, timestamp: new Date().toISOString() }] };
      break;
    }
    case 'slack':
      target = cfg.webhook_url || '';
      payload = { text };
      break;
    case 'webhook':
      target = cfg.webhook_url || '';
      payload = {
        event: resolved ? 'alert.resolved' : 'alert.raised',
        alert_id: alert.id,
        server_id: alert.server_id,
        metric: alert.metric,
        severity: alert.severity,
        title,
        message,
        sent_at: new Date().toISOString(),
      };
      break;
    case 'email': {
      const mc = smtpConfigFromEnv();
      const to = parseRecipients(cfg.emails || '');
      if (to.length === 0) throw new Error('enter at least one email address');
      await sendMail(mc, to, `[HostKit] ${title}`, text);
      return;
    }
    case 'pagerduty':
      target = 'https://events.pagerduty.com/v2/enqueue';
      payload = {
        routing_key: cfg.routing_key || '',
        event_action: resolved ? 'resolve' : 'trigger',
        dedup_key: alert.server_id ? `${alert.server_id}:${alert.metric}` : alert.metric,
        payload: {
          summary: title,
          source: 'hostkit',
          severity: alert.severity === 'warning' ? 'warning' : 'critical',
        },
      };
      break;
    default:
      throw new Error(`unsupported channel type ${ch.type}`);
  }

  if (!validHttpUrl(target)) throw new Error('channel URL is not configured');
  const resp = await fetch(target, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'HostKit' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(12_000),
  });
  if (!resp.ok) {
    const body = await resp.text().catch(() => '');
    throw new Error(`remote returned ${resp.status}: ${body.slice(0, 200)}`);
  }
}

function redactServerNotifications(row) {
  const channels = (Array.isArray(row.channels_json) ? row.channels_json : []).map((c) => {
    const cfg = { ...(c.config || {}) };
    const secretsSet = {};
    for (const k of CHANNEL_SECRET_KEYS[c.type] || []) {
      secretsSet[k] = Boolean(cfg[k]);
      if (cfg[k]) cfg[k] = SECRET_MASK;
    }
    return { ...c, config: cfg, secrets_set: secretsSet };
  });
  return {
    server_id: row.server_id,
    inherit_global: row.inherit_global,
    channels,
    events: row.events_json,
    updated_at: row.updated_at,
  };
}

function mergeServerChannelSecrets(incoming, stored) {
  const byType = new Map();
  for (const s of stored || []) {
    if (!byType.has(s.type)) byType.set(s.type, []);
    byType.get(s.type).push(s);
  }
  const seen = new Map();
  return (incoming || []).map((c) => {
    const idx = seen.get(c.type) || 0;
    seen.set(c.type, idx + 1);
    const prevList = byType.get(c.type) || [];
    const old = idx < prevList.length ? prevList[idx] : null;
    const cfg = { ...(c.config || {}) };
    for (const k of CHANNEL_SECRET_KEYS[c.type] || []) {
      const val = String(cfg[k] || '').trim();
      if (val && val !== SECRET_MASK) continue;
      cfg[k] = old?.config?.[k] || '';
    }
    const { secrets_set, ...rest } = c;
    return { ...rest, config: cfg };
  });
}

export function createAlertsAndSettingsRouter(ctx, requireAdmin) {
  const router = Router();

  // ---------------- Prometheus HTTP Service Discovery ----------------

  const servePrometheusTargets = async (req, res, next) => {
    try {
      const port = (process.env.AGENT_METRICS_PORT || '9100').trim() || '9100';
      const { rows } = await ctx.pool.query(
        `SELECT s.id, s.name, s.host, s.environment, COALESCE(g.name, '') AS group_name
         FROM servers s LEFT JOIN server_groups g ON g.id = s.group_id
         ORDER BY s.name`
      );
      const out = [];
      for (const r of rows) {
        if (!r.host) continue;
        out.push({
          targets: [`${r.host}:${port}`],
          labels: {
            server_id: r.id,
            server_name: r.name,
            environment: r.environment || 'production',
            group: r.group_name,
            job: 'hostkit-agent',
          },
        });
      }
      res.json(out);
    } catch (err) {
      next(err);
    }
  };

  router.get('/observability/prometheus/targets', (req, res, next) => {
    const want = String(process.env.PROMETHEUS_SD_TOKEN || '').trim();
    if (want) {
      const auth = req.get('authorization') || '';
      let got = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
      if (!got) got = String(req.query.token || '');
      if (constantEqual(got, want)) {
        return servePrometheusTargets(req, res, next);
      }
    }
    return requireAdmin(req, res, () => servePrometheusTargets(req, res, next));
  });

  // ---------------- Alerts & Alert Rules ----------------

  router.get('/alerts', requireAdmin, async (req, res, next) => {
    try {
      const conds = [];
      const params = [];
      if (req.query.status) {
        params.push(String(req.query.status));
        conds.push(`a.status = $${params.length}`);
      }
      if (req.query.severity) {
        params.push(String(req.query.severity));
        conds.push(`a.severity = $${params.length}`);
      }
      if (req.query.server_id && isUuid(req.query.server_id)) {
        params.push(String(req.query.server_id));
        conds.push(`a.server_id = $${params.length}`);
      }
      const where = conds.length > 0 ? `WHERE ${conds.join(' AND ')}` : '';
      const { rows } = await ctx.pool.query(
        `SELECT a.*, COALESCE(s.name, '') AS server_name
         FROM alerts a LEFT JOIN servers s ON s.id = a.server_id
         ${where}
         ORDER BY a.created_at DESC LIMIT 200`,
        params
      );
      res.json({ alerts: rows });
    } catch (err) {
      next(err);
    }
  });

  router.get('/alerts/summary', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        `SELECT status, severity, COUNT(*)::int AS count FROM alerts GROUP BY status, severity`
      );
      const summary = { active: 0, acknowledged: 0, resolved: 0, critical: 0, warning: 0, info: 0 };
      for (const r of rows) {
        if (r.status in summary) summary[r.status] += r.count;
        if (r.status === 'active' && r.severity in summary) summary[r.severity] += r.count;
      }
      res.json(summary);
    } catch (err) {
      next(err);
    }
  });

  router.post('/alerts/:id/ack', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'alert not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE alerts
         SET status = 'acknowledged', acknowledged_at = now(), acknowledged_by = $1
         WHERE id = $2 AND status = 'active'
         RETURNING *`,
        [actorFromReq(req), req.params.id]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'alert not found or not active' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.post('/alerts/:id/resolve', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'alert not found' });
    try {
      const { rows } = await ctx.pool.query(
        `UPDATE alerts SET status = 'resolved', resolved_at = now()
         WHERE id = $1 AND status <> 'resolved' RETURNING *`,
        [req.params.id]
      );
      if (rows.length === 0) return res.status(409).json({ error: 'alert not found or already resolved' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.post('/alerts/:id/assign', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'alert not found' });
    try {
      const assignee = String(req.body?.assignee || '').trim();
      if (assignee.length > 64) return res.status(400).json({ error: 'assignee too long' });
      const { rowCount } = await ctx.pool.query(
        `UPDATE alerts SET assigned_to = $1, assigned_at = CASE WHEN $1 = '' THEN NULL ELSE now() END
         WHERE id = $2 AND status <> 'resolved'`,
        [assignee, req.params.id]
      );
      if (rowCount === 0) return res.status(409).json({ error: 'alert not found or already resolved' });
      await auditEvent(ctx.pool, req, 'alert.assign', null, { alert_id: req.params.id, assignee });
      res.json({ status: 'assigned', assigned_to: assignee });
    } catch (err) {
      next(err);
    }
  });

  router.get('/alert-rules', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM alert_rules ORDER BY created_at ASC');
      res.json({ rules: rows });
    } catch (err) {
      next(err);
    }
  });

  const saveAlertRule = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id || '';
    if (id && !isUuid(id)) return res.status(404).json({ error: 'rule not found' });
    try {
      let base = { operator: 'gt', duration_seconds: 60, severity: 'warning', enabled: true };
      if (id) {
        const { rows } = await ctx.pool.query('SELECT * FROM alert_rules WHERE id = $1', [id]);
        if (rows.length === 0) return res.status(404).json({ error: 'rule not found' });
        base = rows[0];
      }
      const inObj = { ...base, ...(req.body || {}) };
      inObj.name = String(inObj.name || '').trim();
      if (!inObj.name || inObj.name.length > 100) return res.status(400).json({ error: 'name is required (max 100 chars)' });
      if (!VALID_METRICS.includes(inObj.metric)) return res.status(400).json({ error: 'invalid metric' });
      if (!['gt', 'lt', 'eq'].includes(inObj.operator)) return res.status(400).json({ error: 'operator must be gt, lt or eq' });
      if (!['critical', 'warning', 'info'].includes(inObj.severity)) return res.status(400).json({ error: 'invalid severity' });
      const threshold = Number(inObj.threshold);
      if (!Number.isFinite(threshold)) return res.status(400).json({ error: 'threshold must be a number' });
      const dur = Number(inObj.duration_seconds ?? 60);
      if (!Number.isInteger(dur) || dur < 0 || dur > 86400) return res.status(400).json({ error: 'duration_seconds must be 0..86400' });

      const ruleId = id || newUuid();
      const { rows } = await ctx.pool.query(
        `INSERT INTO alert_rules(id, name, metric, operator, threshold, duration_seconds, severity, enabled)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (id) DO UPDATE SET
           name=EXCLUDED.name, metric=EXCLUDED.metric, operator=EXCLUDED.operator,
           threshold=EXCLUDED.threshold, duration_seconds=EXCLUDED.duration_seconds,
           severity=EXCLUDED.severity, enabled=EXCLUDED.enabled
         RETURNING *`,
        [ruleId, inObj.name, inObj.metric, inObj.operator, threshold, dur, inObj.severity, Boolean(inObj.enabled)]
      );
      res.status(id ? 200 : 201).json(rows[0]);
    } catch (err) {
      next(err);
    }
  };

  router.post('/alert-rules', requireAdmin, saveAlertRule);
  router.put('/alert-rules/:id', requireAdmin, saveAlertRule);

  router.delete('/alert-rules/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'rule not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM alert_rules WHERE id = $1', [req.params.id]);
      if (rowCount === 0) return res.status(404).json({ error: 'rule not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Global Settings & Fleet ----------------

  router.get('/settings/global/:key', requireAdmin, async (req, res, next) => {
    const key = req.params.key;
    if (!SETTING_KEY_RE.test(key)) return res.status(400).json({ error: 'invalid key' });
    try {
      const { rows } = await ctx.pool.query('SELECT value_json FROM global_settings WHERE key = $1', [key]);
      res.json(rows.length > 0 ? rows[0].value_json : {});
    } catch (err) {
      next(err);
    }
  });

  router.put('/settings/global/:key', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const key = req.params.key;
    if (!SETTING_KEY_RE.test(key)) return res.status(400).json({ error: 'invalid key' });
    const obj = req.body;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return res.status(400).json({ error: 'settings must be a JSON object' });
    }
    for (const [field, min, max] of GLOBAL_SETTING_BOUNDS[key] || []) {
      if (obj[field] !== undefined) {
        if (typeof obj[field] !== 'number' || obj[field] < min || obj[field] > max) {
          return res.status(400).json({ error: `${field} is out of range` });
        }
      }
    }
    try {
      await ctx.pool.query(
        `INSERT INTO global_settings(key, value_json, updated_at) VALUES($1, $2::jsonb, now())
         ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = now()`,
        [key, JSON.stringify(obj)]
      );
      await auditEvent(ctx.pool, req, 'settings.global.updated', null, { key, value: obj });
      res.json(obj);
    } catch (err) {
      next(err);
    }
  });

  router.get('/fleet/groups', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        `SELECT g.*, COUNT(s.id)::int AS server_count
         FROM server_groups g
         LEFT JOIN servers s ON s.group_id = g.id
         GROUP BY g.id ORDER BY LOWER(g.name)`
      );
      res.json({ groups: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/fleet/groups', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    try {
      const name = String(req.body?.name || '').trim();
      const description = String(req.body?.description || '').trim();
      const color = String(req.body?.color || '#3b82f6').trim();
      if (!name || name.length > 64) return res.status(400).json({ error: 'name is required (max 64 characters)' });
      if (!COLOR_RE.test(color)) return res.status(400).json({ error: 'color must be a #rrggbb hex value' });
      const { rows } = await ctx.pool.query(
        `INSERT INTO server_groups(id, name, description, color, created_at, updated_at)
         VALUES($1,$2,$3,$4,now(),now()) RETURNING *`,
        [newUuid(), name, description, color]
      );
      res.status(201).json(rows[0]);
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'a group with that name already exists' });
      next(err);
    }
  });

  router.delete('/fleet/groups/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'group not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM server_groups WHERE id = $1', [req.params.id]);
      if (rowCount === 0) return res.status(404).json({ error: 'group not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  router.get('/fleet/placements', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(
        `SELECT s.id AS server_id, s.name AS server_name, s.group_id, COALESCE(g.name, '') AS group_name,
                COALESCE(g.color, '') AS group_color, s.environment, s.role
         FROM servers s LEFT JOIN server_groups g ON g.id = s.group_id
         ORDER BY s.name`
      );
      res.json({ placements: rows });
    } catch (err) {
      next(err);
    }
  });

  router.put('/servers/:id/group', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const groupId = req.body?.group_id ? String(req.body.group_id) : null;
      const env = req.body?.environment || 'production';
      if (!VALID_ENVS.includes(env)) {
        return res.status(400).json({ error: 'environment must be production, staging, development or testing' });
      }
      if (groupId !== null && !isUuid(groupId)) return res.status(400).json({ error: 'invalid group_id' });
      const { rowCount } = await ctx.pool.query(
        'UPDATE servers SET group_id = $1, environment = $2 WHERE id = $3',
        [groupId, env, id]
      );
      if (rowCount === 0) return res.status(404).json({ error: 'server not found' });
      await auditEvent(ctx.pool, req, 'server.placement.updated', id, { group_id: groupId, environment: env });
      res.json({ server_id: id, group_id: groupId, environment: env });
    } catch (err) {
      if (err.code === '23503') return res.status(400).json({ error: 'group not found' });
      next(err);
    }
  });

  router.post('/fleet/bulk', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    try {
      const { server_ids: serverIds, action, value } = req.body || {};
      if (!Array.isArray(serverIds) || serverIds.length === 0 || serverIds.length > 500 || !serverIds.every(isUuid)) {
        return res.status(400).json({ error: 'server_ids must contain 1-500 UUIDs' });
      }

      if (action === 'set_role') {
        if (!VALID_ROLES.includes(value)) return res.status(400).json({ error: 'invalid role' });
      } else if (action === 'set_environment') {
        if (!VALID_ENVS.includes(value)) return res.status(400).json({ error: 'invalid environment' });
      } else if (action === 'set_group') {
        if (value !== null && !isUuid(value)) return res.status(400).json({ error: 'invalid group id' });
      } else if (action === 'set_tags') {
        if (!Array.isArray(value) || value.length > 32 || !value.every((t) => BULK_TAG_RE.test(String(t)))) {
          return res.status(400).json({ error: 'value must be up to 32 valid tags' });
        }
      } else if (action === 'add_tag' || action === 'remove_tag') {
        if (!BULK_TAG_RE.test(String(value || ''))) return res.status(400).json({ error: 'invalid tag' });
      } else {
        return res.status(400).json({ error: 'unknown action' });
      }

      const results = [];
      for (const sid of serverIds) {
        try {
          if (action === 'set_role') {
            await ctx.pool.query('UPDATE servers SET role = $1 WHERE id = $2', [value, sid]);
          } else if (action === 'set_environment') {
            await ctx.pool.query('UPDATE servers SET environment = $1 WHERE id = $2', [value, sid]);
          } else if (action === 'set_group') {
            await ctx.pool.query('UPDATE servers SET group_id = $1 WHERE id = $2', [value, sid]);
          } else if (action === 'set_tags') {
            await ctx.pool.query('UPDATE servers SET tags = $1::jsonb WHERE id = $2', [JSON.stringify(value), sid]);
          } else if (action === 'add_tag') {
            const { rows } = await ctx.pool.query('SELECT tags FROM servers WHERE id = $1', [sid]);
            const cur = Array.isArray(rows[0]?.tags) ? rows[0].tags : [];
            if (!cur.includes(value)) cur.push(value);
            await ctx.pool.query('UPDATE servers SET tags = $1::jsonb WHERE id = $2', [JSON.stringify(cur), sid]);
          } else if (action === 'remove_tag') {
            const { rows } = await ctx.pool.query('SELECT tags FROM servers WHERE id = $1', [sid]);
            const cur = (Array.isArray(rows[0]?.tags) ? rows[0].tags : []).filter((t) => t !== value);
            await ctx.pool.query('UPDATE servers SET tags = $1::jsonb WHERE id = $2', [JSON.stringify(cur), sid]);
          }
          results.push({ server_id: sid, ok: true });
        } catch (err) {
          results.push({ server_id: sid, ok: false, error: err.message });
        }
      }
      await auditEvent(ctx.pool, req, `fleet.bulk.${action}`, null, { count: serverIds.length });
      res.json({ results });
    } catch (err) {
      next(err);
    }
  });

  router.get('/fleet/metrics/history', requireAdmin, async (req, res, next) => {
    try {
      const ids = String(req.query.server_ids || '')
        .split(',')
        .map((s) => s.trim())
        .filter(isUuid);
      if (ids.length === 0 || ids.length > 8) {
        return res.status(400).json({ error: 'server_ids must contain 1-8 server UUIDs' });
      }
      let plan;
      try {
        plan = planHistory(
          String(req.query.range || '1h'),
          req.query.from ? String(req.query.from) : '',
          req.query.to ? String(req.query.to) : '',
          new Date(),
          ctx.cfg.rawRetentionMs
        );
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
      const series = {};
      for (const sid of ids) {
        series[sid] = await queryHistoryMetrics(ctx.pool, sid, plan);
      }
      res.json({ range: req.query.range || '1h', series });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Notification Channels & Observability ----------------

  router.get('/notifications/channels', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM notification_channels ORDER BY created_at DESC');
      res.json({ channels: rows });
    } catch (err) {
      next(err);
    }
  });

  const saveChannel = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id || '';
    if (id && !isUuid(id)) return res.status(404).json({ error: 'channel not found' });
    try {
      const b = req.body || {};
      const name = String(b.name || '').trim();
      const type = String(b.type || '').trim();
      if (!name || name.length > 80) return res.status(400).json({ error: 'name is required (max 80 chars)' });
      if (!['slack', 'discord', 'telegram', 'email', 'webhook'].includes(type)) {
        return res.status(400).json({ error: 'invalid channel type' });
      }
      const cid = id || newUuid();
      const { rows } = await ctx.pool.query(
        `INSERT INTO notification_channels(id, name, type, config_json, enabled)
         VALUES($1,$2,$3,$4::jsonb,$5)
         ON CONFLICT (id) DO UPDATE SET
           name=EXCLUDED.name, type=EXCLUDED.type, config_json=EXCLUDED.config_json, enabled=EXCLUDED.enabled
         RETURNING *`,
        [cid, name, type, JSON.stringify(b.config_json || b.config || {}), b.enabled !== undefined ? Boolean(b.enabled) : true]
      );
      res.status(id ? 200 : 201).json(rows[0]);
    } catch (err) {
      next(err);
    }
  };

  router.post('/notifications/channels', requireAdmin, saveChannel);
  router.put('/notifications/channels/:id', requireAdmin, saveChannel);

  router.delete('/notifications/channels/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'channel not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM notification_channels WHERE id = $1', [req.params.id]);
      if (rowCount === 0) return res.status(404).json({ error: 'channel not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  router.post('/notifications/channels/:id/test', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'channel not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM notification_channels WHERE id = $1', [req.params.id]);
      if (rows.length === 0) return res.status(404).json({ error: 'channel not found' });
      try {
        const result = await sendGlobalNotification(rows[0], 'HostKit test alert', 'Test notification from HostKit.', 'info');
        res.json({ ok: true, status_code: result.statusCode });
      } catch (err) {
        res.json({ ok: false, status_code: err.statusCode || 0, error: err.message });
      }
    } catch (err) {
      next(err);
    }
  });

  router.get('/observability/integrations', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM observability_integrations ORDER BY created_at DESC');
      res.json({ integrations: rows.map(({ api_token, ...rest }) => rest) });
    } catch (err) {
      next(err);
    }
  });

  const saveIntegration = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id || '';
    if (id && !isUuid(id)) return res.status(404).json({ error: 'integration not found' });
    try {
      let cur = { enabled: true, api_token: '', config_json: {} };
      if (id) {
        const { rows } = await ctx.pool.query('SELECT * FROM observability_integrations WHERE id = $1', [id]);
        if (rows.length === 0) return res.status(404).json({ error: 'integration not found' });
        cur = rows[0];
      }
      const b = req.body || {};
      const name = String(b.name ?? cur.name ?? '').trim();
      const type = String(b.type ?? cur.type ?? '').trim();
      const url = String(b.url ?? cur.url ?? '').trim().replace(/\/+$/, '');
      if (!name || name.length > 80) return res.status(400).json({ error: 'name is required (max 80 characters)' });
      if (!OBS_HEALTH_PATHS[type]) return res.status(400).json({ error: 'invalid integration type' });
      if (!validHttpUrl(url)) return res.status(400).json({ error: 'url must be an http(s) URL' });

      const iid = id || newUuid();
      const apiToken = b.api_token !== undefined ? String(b.api_token) : cur.api_token || '';
      const { rows } = await ctx.pool.query(
        `INSERT INTO observability_integrations(id, name, type, url, api_token, config_json, enabled)
         VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)
         ON CONFLICT (id) DO UPDATE SET
           name=EXCLUDED.name, type=EXCLUDED.type, url=EXCLUDED.url,
           api_token=CASE WHEN EXCLUDED.api_token <> '' THEN EXCLUDED.api_token ELSE observability_integrations.api_token END,
           config_json=EXCLUDED.config_json, enabled=EXCLUDED.enabled
         RETURNING *`,
        [iid, name, type, url, apiToken, JSON.stringify(b.config_json ?? cur.config_json ?? {}), b.enabled ?? cur.enabled]
      );
      const { api_token, ...redacted } = rows[0];
      res.status(id ? 200 : 201).json(redacted);
    } catch (err) {
      next(err);
    }
  };

  router.post('/observability/integrations', requireAdmin, saveIntegration);
  router.put('/observability/integrations/:id', requireAdmin, saveIntegration);

  router.delete('/observability/integrations/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'integration not found' });
    try {
      const { rowCount } = await ctx.pool.query('DELETE FROM observability_integrations WHERE id = $1', [req.params.id]);
      if (rowCount === 0) return res.status(404).json({ error: 'integration not found' });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  router.post('/observability/integrations/:id/test', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'integration not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM observability_integrations WHERE id = $1', [req.params.id]);
      if (rows.length === 0) return res.status(404).json({ error: 'integration not found' });
      const o = rows[0];
      const target = `${o.url}${OBS_HEALTH_PATHS[o.type] || '/'}`;
      const start = Date.now();
      let health = 'down';
      let code = 0;
      let msg = 'ok';
      try {
        const headers = o.api_token ? { Authorization: `Bearer ${o.api_token}` } : {};
        const resp = await fetch(target, { headers, signal: AbortSignal.timeout(8000) });
        code = resp.status;
        const latency = Date.now() - start;
        if (code < 300 && latency < 3000) health = 'healthy';
        else if (code < 500) {
          health = 'degraded';
          msg = code < 300 ? 'slow response' : `HTTP ${code}`;
        } else {
          health = 'down';
          msg = `HTTP ${code}`;
        }
      } catch {
        health = 'down';
        msg = 'could not reach endpoint';
      }
      const latencyMs = Date.now() - start;
      await ctx.pool.query(
        'UPDATE observability_integrations SET health_status = $1, last_checked_at = now() WHERE id = $2',
        [health, o.id]
      );
      res.json({ health_status: health, status_code: code, latency_ms: latencyMs, message: msg });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Per-Server Notifications, Alert Rules, Silence ----------------

  router.get('/servers/:id/notifications', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: srv } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });
      const { rows } = await ctx.pool.query('SELECT * FROM server_notifications WHERE server_id = $1', [id]);
      if (rows.length === 0) {
        return res.json({
          server_id: id,
          inherit_global: true,
          channels: [],
          events: { critical: true, warning: true, backups: true, lifecycle: true, reports: false },
        });
      }
      res.json(redactServerNotifications(rows[0]));
    } catch (err) {
      next(err);
    }
  });

  router.put('/servers/:id/notifications', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: srv } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });
      const b = req.body || {};
      const channels = Array.isArray(b.channels) ? b.channels : [];
      if (channels.length > 20) return res.status(422).json({ error: 'at most 20 channels' });

      const { rows: curRows } = await ctx.pool.query('SELECT channels_json FROM server_notifications WHERE server_id = $1', [id]);
      const merged = mergeServerChannelSecrets(channels, curRows[0]?.channels_json || []);

      const { rows } = await ctx.pool.query(
        `INSERT INTO server_notifications(server_id, inherit_global, channels_json, events_json, updated_at)
         VALUES($1,$2,$3::jsonb,$4::jsonb,now())
         ON CONFLICT (server_id) DO UPDATE SET
           inherit_global=EXCLUDED.inherit_global, channels_json=EXCLUDED.channels_json,
           events_json=EXCLUDED.events_json, updated_at=now()
         RETURNING *`,
        [
          id,
          b.inherit_global !== undefined ? Boolean(b.inherit_global) : true,
          JSON.stringify(merged),
          JSON.stringify(b.events || { critical: true, warning: true, backups: true, lifecycle: true, reports: false }),
        ]
      );
      res.json(redactServerNotifications(rows[0]));
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/notifications/test', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: srv } = await ctx.pool.query('SELECT host FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });
      try {
        await sendServerChannelNotification(
          req.body || {},
          'HostKit',
          `Test notification from server ${srv[0].host}`,
          { severity: 'info', metric: 'test' },
          false
        );
        res.json({ success: true, message: 'Ping delivered' });
      } catch (err) {
        res.status(400).json({ success: false, error: err.message });
      }
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/alert-rules', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: srv } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (srv.length === 0) return res.status(404).json({ error: 'server not found' });
      const { rows } = await ctx.pool.query('SELECT * FROM server_alert_rules WHERE server_id = $1', [id]);
      if (rows.length === 0) {
        return res.json({
          server_id: id,
          inherit_global: true,
          cpu_warning_pct: 80,
          cpu_critical_pct: 95,
          cpu_duration_sec: 180,
          memory_warning_pct: 85,
          memory_critical_pct: 95,
          disk_warning_pct: 85,
          disk_critical_pct: 92,
          disk_min_free_gb: 5,
          heartbeat_timeout_sec: 120,
          watchdog_services: [],
          silenced_until: null,
        });
      }
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.put('/servers/:id/alert-rules', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const b = req.body || {};
      const pairs = [
        ['cpu', Number(b.cpu_warning_pct ?? 80), Number(b.cpu_critical_pct ?? 95)],
        ['memory', Number(b.memory_warning_pct ?? 85), Number(b.memory_critical_pct ?? 95)],
        ['disk', Number(b.disk_warning_pct ?? 85), Number(b.disk_critical_pct ?? 92)],
      ];
      for (const [name, warn, crit] of pairs) {
        if (warn < 0 || warn > 100 || crit < 0 || crit > 100) {
          return res.status(422).json({ error: `${name} thresholds must be 0-100%` });
        }
        if (warn > crit) return res.status(422).json({ error: `${name} warning must not exceed critical` });
      }
      const hb = Number(b.heartbeat_timeout_sec ?? 120);
      if (hb < 30 || hb > 86400) return res.status(422).json({ error: 'heartbeat timeout must be 30-86400 seconds' });

      const { rows } = await ctx.pool.query(
        `INSERT INTO server_alert_rules(
           server_id, inherit_global, cpu_warning_pct, cpu_critical_pct, cpu_duration_sec,
           memory_warning_pct, memory_critical_pct, disk_warning_pct, disk_critical_pct,
           disk_min_free_gb, heartbeat_timeout_sec, watchdog_services, updated_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::text[],now())
         ON CONFLICT (server_id) DO UPDATE SET
           inherit_global=EXCLUDED.inherit_global, cpu_warning_pct=EXCLUDED.cpu_warning_pct,
           cpu_critical_pct=EXCLUDED.cpu_critical_pct, cpu_duration_sec=EXCLUDED.cpu_duration_sec,
           memory_warning_pct=EXCLUDED.memory_warning_pct, memory_critical_pct=EXCLUDED.memory_critical_pct,
           disk_warning_pct=EXCLUDED.disk_warning_pct, disk_critical_pct=EXCLUDED.disk_critical_pct,
           disk_min_free_gb=EXCLUDED.disk_min_free_gb, heartbeat_timeout_sec=EXCLUDED.heartbeat_timeout_sec,
           watchdog_services=EXCLUDED.watchdog_services, updated_at=now()
         RETURNING *`,
        [
          id,
          b.inherit_global !== undefined ? Boolean(b.inherit_global) : true,
          pairs[0][1],
          pairs[0][2],
          Number(b.cpu_duration_sec ?? 180),
          pairs[1][1],
          pairs[1][2],
          pairs[2][1],
          pairs[2][2],
          Number(b.disk_min_free_gb ?? 5),
          hb,
          Array.isArray(b.watchdog_services) ? b.watchdog_services.map(String) : [],
        ]
      );
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/silence', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const mins = Number(req.body?.duration_minutes ?? 0);
      if (!Number.isInteger(mins) || mins < 0 || mins > 7 * 24 * 60) {
        return res.status(422).json({ error: 'duration must be 0-10080 minutes (0 unsilences)' });
      }
      const until = mins === 0 ? null : new Date(Date.now() + mins * 60 * 1000);
      const { rows } = await ctx.pool.query(
        `INSERT INTO server_alert_rules(server_id, silenced_until, updated_at)
         VALUES($1, $2, now())
         ON CONFLICT (server_id) DO UPDATE SET silenced_until = EXCLUDED.silenced_until, updated_at = now()
         RETURNING *`,
        [id, until]
      );
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  return router;
}
