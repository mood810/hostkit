import net from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import { Router } from 'express';
import { withTransaction } from '../db/pool.js';
import {
  actorFromReq,
  auditEvent,
  authenticateAgent,
  requireRole,
} from '../middleware/auth.js';
import {
  clientKey,
  compareVersions,
  constantEqual,
  hashToken,
  isUuid,
  newUuid,
  normalizeArch,
  resolveStatus,
  ServerStatus,
} from '../utils/crypto.js';
import { AGENT_RELEASE_ASSETS } from '../utils/operations.js';
import {
  buildLatestPayload,
  enqueueOperationFromRequest,
  formatServerRow,
  getServersInMaintenance,
  planHistory,
  queryHistoryMetrics,
  SERVER_COLS,
} from '../utils/storeHelpers.js';
import { normalizeHeartbeat, ValidationError } from '../utils/telemetry.js';

const ONE_TIME_ENROLL_TTL_MS = 15 * 60 * 1000;
const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$/;
const HOSTNAME_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const KNOWN_RESTRICTIONS = new Set([
  'no_reboot',
  'no_package_changes',
  'no_user_changes',
  'no_firewall_changes',
  'read_only_files',
  'maintenance_window_only',
]);

let releaseCache = { fetchedAt: 0, releases: [] };

function releasesRepo() {
  return (process.env.AGENT_GITHUB_REPO || 'mood810/hostkit').trim();
}

async function fetchAgentReleases(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && releaseCache.releases.length > 0 && now - releaseCache.fetchedAt < 5 * 60 * 1000) {
    return releaseCache.releases;
  }

  const url = `https://api.github.com/repos/${releasesRepo()}/releases?per_page=15`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'HostKit-ControlPlane',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const resp = await fetch(url, { headers, signal: AbortSignal.timeout(15_000) });
  if (!resp.ok) {
    throw new Error(`GitHub releases returned HTTP ${resp.status}`);
  }
  const raw = await resp.json();
  const list = [];
  for (const r of raw) {
    if (r.draft) continue;
    const assetsMap = {};
    const checksums = {};
    for (const a of r.assets || []) {
      assetsMap[a.name] = { url: a.browser_download_url, size: a.size };
    }
    // Parse SHA256SUMS asset if present
    const sumsAsset = assetsMap['SHA256SUMS'] || assetsMap['SHA256SUMS.txt'];
    if (sumsAsset?.url) {
      try {
        const sResp = await fetch(sumsAsset.url, { headers, signal: AbortSignal.timeout(10_000) });
        if (sResp.ok) {
          const text = await sResp.text();
          for (const line of text.split(/\r?\n/)) {
            const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
            if (m) {
              const sum = m[1].toLowerCase();
              const fname = path.posix.basename(m[2].trim());
              for (const [arch, assetName] of Object.entries(AGENT_RELEASE_ASSETS)) {
                if (fname === assetName) checksums[arch] = sum;
              }
            }
          }
        }
      } catch {
        // continue without checksums if fetch fails
      }
    }
    list.push({
      tag: r.tag_name,
      name: r.name || r.tag_name,
      prerelease: Boolean(r.prerelease),
      published_at: r.published_at,
      checksums,
      assets: assetsMap,
    });
  }

  releaseCache = { fetchedAt: now, releases: list };
  return list;
}

function validateServerSettings(inObj) {
  const out = { ...inObj };
  out.name = String(out.name || '').trim();
  if (!out.name || out.name.length > 100) {
    return 'name must be 1-100 characters';
  }
  if (!['production', 'staging', 'development', 'testing'].includes(out.environment || 'production')) {
    return 'environment must be production, staging, development or testing';
  }
  out.environment = out.environment || 'production';
  out.description = String(out.description || '');
  out.notes = String(out.notes || '');
  if (out.description.length > 500 || out.notes.length > 5000) {
    return 'description (500) or notes (5000) too long';
  }
  const interval = Number(out.telemetry_interval_seconds ?? 15);
  if (!Number.isInteger(interval) || interval < 5 || interval > 3600) {
    return 'telemetry interval must be 5-3600 seconds';
  }
  out.telemetry_interval_seconds = interval;
  if (!['debug', 'info', 'warn', 'error'].includes(out.agent_log_level || 'info')) {
    return 'invalid agent log level';
  }
  out.agent_log_level = out.agent_log_level || 'info';

  for (const k of ['cpu_alert_percent', 'memory_alert_percent', 'disk_alert_percent']) {
    const v = Number(out[k] ?? 90);
    if (!Number.isInteger(v) || v < 1 || v > 100) {
      return 'alert thresholds must be 1-100';
    }
    out[k] = v;
  }

  const tags = Array.isArray(out.tags) ? out.tags : [];
  if (tags.length > 20) return 'at most 20 tags';
  const cleanTags = [];
  const seenTags = new Set();
  for (const raw of tags) {
    const t = String(raw || '').trim();
    if (!t) continue;
    if (!TAG_RE.test(t)) return `invalid tag ${t}`;
    if (!seenTags.has(t)) {
      seenTags.add(t);
      cleanTags.push(t);
    }
  }
  out.tags = cleanTags;

  out.hostname = String(out.hostname || '').trim();
  if (out.hostname && (out.hostname.length > 253 || !HOSTNAME_RE.test(out.hostname))) {
    return 'invalid hostname';
  }
  for (const k of ['purpose', 'server_group', 'provider', 'location', 'maintenance_window']) {
    out[k] = String(out[k] || '').trim();
    if (out[k].length > 100) return 'profile fields are limited to 100 characters';
  }
  out.timezone = String(out.timezone || '').trim();
  if (out.timezone) {
    try {
      Intl.DateTimeFormat(undefined, { timeZone: out.timezone });
    } catch {
      return `unknown time zone "${out.timezone}"`;
    }
  }
  out.backup_preference = String(out.backup_preference || '').trim();
  if (!['', 'none', 'daily', 'weekly', 'monthly'].includes(out.backup_preference)) {
    return 'backup preference must be none, daily, weekly or monthly';
  }

  const cleanIps = [];
  const seenIps = new Set();
  for (const raw of Array.isArray(out.extra_ips) ? out.extra_ips : []) {
    const s = String(raw || '').trim();
    if (!s || seenIps.has(s)) continue;
    const [ip, mask] = s.split('/');
    const kind = net.isIP(ip);
    if (!kind) return `invalid IP address "${s}"`;
    if (mask !== undefined) {
      const p = Number.parseInt(mask, 10);
      if (!Number.isInteger(p) || p < 0 || p > (kind === 4 ? 32 : 128)) {
        return `invalid IP address "${s}"`;
      }
    }
    seenIps.add(s);
    cleanIps.push(s);
  }
  if (cleanIps.length > 32) return 'at most 32 extra_ips';
  out.extra_ips = cleanIps;

  const cleanRoots = [];
  const seenRoots = new Set();
  for (const raw of Array.isArray(out.file_roots) ? out.file_roots : []) {
    const s = String(raw || '').trim();
    if (!s || seenRoots.has(s)) continue;
    if (!s.startsWith('/') || s.includes('..') || s.includes('\0') || path.posix.normalize(s) !== s) {
      return `file root "${s}" must be a clean absolute path`;
    }
    for (const blocked of ['/proc', '/sys', '/dev']) {
      if (s === blocked || s.startsWith(`${blocked}/`)) {
        return `${blocked} cannot be a file root`;
      }
    }
    seenRoots.add(s);
    cleanRoots.push(s);
  }
  if (cleanRoots.length > 32) return 'at most 32 file_roots';
  out.file_roots = cleanRoots;

  const cleanRestr = [];
  const seenRestr = new Set();
  for (const raw of Array.isArray(out.restrictions) ? out.restrictions : []) {
    const s = String(raw || '').trim();
    if (!s || seenRestr.has(s)) continue;
    if (!KNOWN_RESTRICTIONS.has(s)) return `unknown restriction "${s}"`;
    seenRestr.add(s);
    cleanRestr.push(s);
  }
  if (cleanRestr.length > 16) return 'at most 16 restrictions';
  out.restrictions = cleanRestr;

  return { value: out };
}

function formatSettingsRow(r) {
  return {
    server_id: r.id,
    name: r.name,
    tags: Array.isArray(r.tags) ? r.tags : [],
    environment: r.environment || 'production',
    description: r.description || '',
    notes: r.notes || '',
    telemetry_interval_seconds: r.telemetry_interval_seconds ?? 15,
    agent_log_level: r.agent_log_level || 'info',
    cpu_alert_percent: r.cpu_alert_percent ?? 90,
    memory_alert_percent: r.memory_alert_percent ?? 90,
    disk_alert_percent: r.disk_alert_percent ?? 85,
    hostname: r.display_hostname || '',
    purpose: r.purpose || '',
    server_group: r.server_group || '',
    provider: r.provider || '',
    location: r.location || '',
    extra_ips: Array.isArray(r.extra_ips) ? r.extra_ips : [],
    timezone: r.timezone || '',
    file_roots: Array.isArray(r.file_roots) ? r.file_roots : [],
    restrictions: Array.isArray(r.restrictions) ? r.restrictions : [],
    maintenance_window: r.maintenance_window || '',
    backup_preference: r.backup_preference || '',
    updated_at: r.settings_updated_at || r.created_at,
  };
}

export function createServersRouter(ctx, requireAdmin) {
  const router = Router();

  // ---------------- Agent Routes ----------------

  router.post('/agents/enroll', async (req, res, next) => {
    try {
      const body = req.body || {};
      const serverId = String(body.server_id || '');
      const token = String(body.token || '');
      if (!isUuid(serverId) || !token) {
        return res.status(401).json({ error: 'invalid enrollment credentials' });
      }
      const ip = clientKey(req);
      if (ctx.authFailLimit) {
        const { allowed, waitMs } = ctx.authFailLimit.allow(ip);
        if (!allowed) {
          res.setHeader('Retry-After', String(Math.ceil(waitMs / 1000)));
          return res.status(429).json({ error: 'too many failed authentication attempts' });
        }
      }

      const { rows } = await ctx.pool.query('SELECT agent_token_hash FROM servers WHERE id = $1', [serverId]);
      if (rows.length === 0 || !rows[0].agent_token_hash || !constantEqual(rows[0].agent_token_hash, hashToken(ctx.pepper, token))) {
        return res.status(401).json({ error: 'invalid enrollment credentials' });
      }
      if (ctx.authFailLimit) ctx.authFailLimit.refund(ip);

      await ctx.pool.query(
        `UPDATE servers SET os = COALESCE(NULLIF($1,''), os), last_seen = now() WHERE id = $2`,
        [String(body.os || ''), serverId]
      );
      res.json({ status: 'enrolled', server_id: serverId });
    } catch (err) {
      next(err);
    }
  });

  router.post('/agent/enroll', async (req, res, next) => {
    try {
      const body = req.body || {};
      const rawToken = String(body.token || '').trim();
      if (!rawToken) {
        return res.status(401).json({ error: 'invalid enrollment token' });
      }
      const ip = clientKey(req);
      if (ctx.authFailLimit) {
        const { allowed, waitMs } = ctx.authFailLimit.allow(ip);
        if (!allowed) {
          res.setHeader('Retry-After', String(Math.ceil(waitMs / 1000)));
          return res.status(429).json({ error: 'too many failed enrollment attempts' });
        }
      }

      const newAgentToken = `${newUuid()}.${newUuid()}`;
      const now = new Date();
      const rawHash = hashToken(ctx.pepper, rawToken);
      const newHash = hashToken(ctx.pepper, newAgentToken);

      const serverId = await withTransaction(ctx.pool, async (client) => {
        const { rows } = await client.query(
          `UPDATE agent_enrollment_tokens
           SET used_at = $1
           WHERE token_hash = $2 AND used_at IS NULL AND expires_at > $1
           RETURNING server_id`,
          [now, rawHash]
        );
        if (rows.length === 0) return null;
        const sid = rows[0].server_id;
        await client.query(
          `UPDATE servers
           SET agent_token_hash = $1,
               agent_token_created_at = $2,
               agent_token_revoked_at = NULL,
               hostname = COALESCE(NULLIF($3,''), hostname),
               os = COALESCE(NULLIF($4,''), os),
               arch = COALESCE(NULLIF($5,''), arch),
               last_seen = $2
           WHERE id = $6`,
          [
            newHash,
            now,
            String(body.hostname || '').trim(),
            String(body.os || '').trim(),
            String(body.arch || '').trim(),
            sid,
          ]
        );
        return sid;
      });

      if (!serverId) {
        return res.status(401).json({ error: 'enrollment token invalid or expired' });
      }
      if (ctx.authFailLimit) ctx.authFailLimit.refund(ip);

      await auditEvent(ctx.pool, req, 'agent.enrolled', serverId, {
        hostname: String(body.hostname || '').trim(),
        os: String(body.os || '').trim(),
        arch: String(body.arch || '').trim(),
        machine_id: String(body.machine_id || '').trim(),
      });

      res.json({ status: 'enrolled', server_id: serverId, agent_token: newAgentToken });
    } catch (err) {
      next(err);
    }
  });

  router.post('/agents/heartbeat', async (req, res, next) => {
    try {
      const body = req.body || {};
      const bodyServerId = String(body.server_id || '');
      const serverId = await authenticateAgent(ctx, req, res, bodyServerId);
      if (!serverId) return;

      if (!body.server_id) body.server_id = serverId;
      const now = new Date();
      let snap;
      try {
        snap = normalizeHeartbeat(body, now);
      } catch (err) {
        if (err instanceof ValidationError) {
          return res.status(422).json({ error: err.message });
        }
        return res.status(400).json({ error: 'invalid telemetry payload' });
      }

      if (ctx.ingestLimit) {
        const { allowed, waitMs } = ctx.ingestLimit.allow(serverId);
        if (!allowed) {
          res.setHeader('Retry-After', String(Math.ceil(waitMs / 1000)));
          return res.status(429).json({ error: 'ingest rate limit exceeded' });
        }
      }

      const agentVersion = String(body.agent_version || '');
      const inserted = await withTransaction(ctx.pool, async (client) => {
        const sy = snap.system;
        const boot = sy.boot_time > 0 ? new Date(sy.boot_time * 1000) : null;
        const errsJSON = JSON.stringify(snap.errors || []);
        const r1 = await client.query(
          `INSERT INTO system_metrics(
             server_id, collected_at, received_at, load1, load5, load15, logical_cores,
             uptime_seconds, boot_time, net_rx_bytes_per_sec, net_tx_bytes_per_sec,
             net_rate_valid, collection_errors, net_totals_scope
           ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14)
           ON CONFLICT DO NOTHING`,
          [
            serverId,
            snap.collected_at,
            now,
            sy.load1,
            sy.load5,
            sy.load15,
            sy.logical_cores,
            sy.uptime_seconds,
            boot,
            snap.network.rx_bytes_per_sec,
            snap.network.tx_bytes_per_sec,
            snap.network.rate_valid,
            errsJSON,
            snap.network.totals_scope || '',
          ]
        );

        if (r1.rowCount === 0) {
          await client.query(
            `UPDATE servers SET last_seen = GREATEST(COALESCE(last_seen, $2), $2) WHERE id = $1`,
            [serverId, now]
          );
          return false;
        }

        const errText = (snap.errors || []).join(' ').toLowerCase();
        const failed = {
          cpu: errText.includes('cpu:'),
          memory: errText.includes('memory:'),
          disk: errText.includes('disk:'),
          network: errText.includes('network:'),
        };

        if (!failed.cpu) {
          const c = snap.cpu;
          await client.query(
            `INSERT INTO cpu_metrics(server_id, collected_at, usage_percent, cores, per_core_percent, user_percent, system_percent, iowait_percent, steal_percent)
             VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9)`,
            [
              serverId,
              snap.collected_at,
              c.usage_percent,
              c.cores,
              JSON.stringify(c.per_core_percent || []),
              c.user_percent ?? null,
              c.system_percent ?? null,
              c.iowait_percent ?? null,
              c.steal_percent ?? null,
            ]
          );
        }

        if (!failed.memory && snap.memory.total_bytes > 0) {
          const m = snap.memory;
          await client.query(
            `INSERT INTO memory_metrics(server_id, collected_at, total_bytes, used_bytes, available_bytes, free_bytes, cached_bytes, buffers_bytes, used_percent)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
            [
              serverId,
              snap.collected_at,
              m.total_bytes,
              m.used_bytes,
              m.available_bytes,
              m.free_bytes,
              m.cached_bytes,
              m.buffers_bytes,
              m.used_percent,
            ]
          );
          const sw = snap.swap;
          await client.query(
            `INSERT INTO swap_metrics(server_id, collected_at, total_bytes, used_bytes, available_bytes, used_percent)
             VALUES($1,$2,$3,$4,$5,$6)`,
            [serverId, snap.collected_at, sw.total_bytes, sw.used_bytes, sw.available_bytes, sw.used_percent]
          );
        }

        if (!failed.disk) {
          for (const d of snap.disks) {
            await client.query(
              `INSERT INTO disk_metrics(server_id, collected_at, mount_point, device, fs_type, total_bytes, used_bytes, available_bytes, used_percent)
               VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
              [
                serverId,
                snap.collected_at,
                d.mount_point,
                d.device,
                d.fs_type,
                d.total_bytes,
                d.used_bytes,
                d.available_bytes,
                d.used_percent,
              ]
            );
          }
        }

        if (!failed.network) {
          for (const it of snap.network.interfaces) {
            await client.query(
              `INSERT INTO network_metrics(
                 server_id, collected_at, interface, addresses, rx_bytes, tx_bytes,
                 rx_packets, tx_packets, rx_errors, tx_errors, rx_bytes_per_sec, tx_bytes_per_sec,
                 is_virtual, link_up, rx_packets_per_sec, tx_packets_per_sec
               ) VALUES($1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
              [
                serverId,
                snap.collected_at,
                it.name,
                JSON.stringify(it.addresses || []),
                it.rx_bytes,
                it.tx_bytes,
                it.rx_packets,
                it.tx_packets,
                it.rx_errors,
                it.tx_errors,
                it.rx_bytes_per_sec,
                it.tx_bytes_per_sec,
                it.virtual,
                it.up,
                it.rx_packets_per_sec,
                it.tx_packets_per_sec,
              ]
            );
          }
        }

        await client.query(
          `INSERT INTO server_latest_metrics(server_id, collected_at, received_at, agent_version, snapshot)
           VALUES($1,$2,$3,$4,$5::jsonb)
           ON CONFLICT (server_id) DO UPDATE SET
             collected_at = EXCLUDED.collected_at,
             received_at = EXCLUDED.received_at,
             agent_version = EXCLUDED.agent_version,
             snapshot = EXCLUDED.snapshot
           WHERE server_latest_metrics.collected_at < EXCLUDED.collected_at`,
          [serverId, snap.collected_at, now, agentVersion, JSON.stringify(snap)]
        );

        await client.query(
          `UPDATE servers
           SET last_seen = GREATEST(COALESCE(last_seen, $2), $2),
               last_collected_at = GREATEST(COALESCE(last_collected_at, $3), $3),
               os = COALESCE(NULLIF($4,''), os),
               hostname = COALESCE(NULLIF($5,''), hostname),
               kernel = COALESCE(NULLIF($6,''), kernel),
               arch = COALESCE(NULLIF($7,''), arch),
               cpu_model = COALESCE(NULLIF($8,''), cpu_model),
               logical_cores = CASE WHEN $9::int > 0 THEN $9::int ELSE logical_cores END,
               memory_total_bytes = CASE WHEN $10::bigint > 0 THEN $10::bigint ELSE memory_total_bytes END,
               boot_time = COALESCE($11, boot_time),
               agent_version = COALESCE(NULLIF($12,''), agent_version)
           WHERE id = $1`,
          [
            serverId,
            now,
            snap.collected_at,
            sy.os,
            sy.hostname,
            sy.kernel,
            sy.arch,
            sy.cpu_model,
            sy.logical_cores,
            snap.memory.total_bytes,
            boot,
            agentVersion,
          ]
        );
        return true;
      });

      if (inserted && ctx.hub) {
        await ctx.hub.notify(ctx.pool, serverId);
      }

      res.json({ status: 'ok', duplicate: !inserted });
    } catch (err) {
      next(err);
    }
  });

  router.get('/agents/releases/:tag/:asset', async (req, res, next) => {
    try {
      const serverId = await authenticateAgent(ctx, req, res, '');
      if (!serverId) return;

      const { tag, asset } = req.params;
      if (!Object.values(AGENT_RELEASE_ASSETS).includes(asset)) {
        return res.status(404).json({ error: 'release asset not found' });
      }
      const list = await fetchAgentReleases(false);
      const rel = list.find((r) => r.tag === tag);
      const item = rel?.assets?.[asset];
      if (!item?.url) {
        return res.status(404).json({ error: 'release asset not found' });
      }

      const dl = await fetch(item.url, {
        headers: { 'User-Agent': 'HostKit-ControlPlane' },
        signal: AbortSignal.timeout(10 * 60 * 1000),
      });
      if (!dl.ok || !dl.body) {
        return res.status(502).json({ error: `download failed: HTTP ${dl.status}` });
      }
      res.setHeader('Content-Type', 'application/octet-stream');
      if (item.size > 0) res.setHeader('Content-Length', String(item.size));
      Readable.fromWeb(dl.body).pipe(res);
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Dashboard Server & Telemetry Routes ----------------

  router.get('/metrics/latest', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(`SELECT ${SERVER_COLS} FROM servers ORDER BY created_at DESC`);
      const maintSet = await getServersInMaintenance(ctx.pool);
      const now = new Date();
      const counts = {};
      const items = [];

      for (const row of rows) {
        const srv = formatServerRow(row, ctx.cfg, maintSet, now.getTime());
        counts[srv.status] = (counts[srv.status] || 0) + 1;
        const metrics = await buildLatestPayload(
          ctx.pool,
          srv.id,
          { lastSeen: srv.last_seen, revoked: srv.agent_disconnected },
          ctx.cfg,
          now
        );
        items.push({ server: srv, metrics });
      }

      res.json({
        servers: items,
        total: items.length,
        status_count: counts,
        generated_at: now.toISOString(),
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers', requireAdmin, async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query(`SELECT ${SERVER_COLS} FROM servers ORDER BY created_at DESC`);
      const maintSet = await getServersInMaintenance(ctx.pool);
      const nowMs = Date.now();
      res.json(rows.map((r) => formatServerRow(r, ctx.cfg, maintSet, nowMs)));
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    try {
      const body = req.body || {};
      const name = String(body.name || '').trim();
      const host = String(body.host || '').trim();
      const kind = String(body.kind || 'vps').trim() || 'vps';
      const os = String(body.os || '').trim();
      if (!name || !host) {
        return res.status(400).json({ error: 'name and host are required' });
      }
      const id = newUuid();
      const { rows } = await ctx.pool.query(
        `INSERT INTO servers(id, name, kind, host, os)
         VALUES($1, $2, $3, $4, $5)
         RETURNING ${SERVER_COLS}`,
        [id, name, kind, host, os]
      );
      await auditEvent(ctx.pool, req, 'server.created', id, { name, host });
      res.status(201).json(formatServerRow(rows[0], ctx.cfg));
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id', requireAdmin, async (req, res, next) => {
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(`SELECT ${SERVER_COLS} FROM servers WHERE id = $1`, [req.params.id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const maintSet = await getServersInMaintenance(ctx.pool);
      res.json(formatServerRow(rows[0], ctx.cfg, maintSet));
    } catch (err) {
      next(err);
    }
  });

  router.delete('/servers/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT name FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const confirmName = String(req.body?.confirm_name || '').trim();
      if (confirmName !== rows[0].name) {
        return res.status(422).json({ error: 'confirm_name must match the server name' });
      }
      await ctx.pool.query('DELETE FROM servers WHERE id = $1', [id]);
      await auditEvent(ctx.pool, req, 'server.deleted', id, { name: rows[0].name });
      res.json({ deleted: true });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/enrollment-tokens', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const token = `${newUuid()}.${newUuid()}`;
      const { rowCount } = await ctx.pool.query(
        `UPDATE servers
         SET agent_token_hash = $1, agent_token_created_at = now(), agent_token_revoked_at = NULL
         WHERE id = $2`,
        [hashToken(ctx.pepper, token), id]
      );
      if (rowCount === 0) return res.status(404).json({ error: 'server not found' });
      await auditEvent(ctx.pool, req, 'agent_token.issued', id, {});
      res.status(201).json({ token, warning: 'Copy this token now. It is not stored in plaintext.' });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/one-time-tokens', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const rawToken = `hk_ott_${newUuid()}.${newUuid()}`;
      const now = new Date();
      const expiresAt = new Date(now.getTime() + ONE_TIME_ENROLL_TTL_MS);
      await ctx.pool.query(
        `INSERT INTO agent_enrollment_tokens(id, server_id, token_hash, expires_at, created_at)
         VALUES($1, $2, $3, $4, $5)`,
        [newUuid(), id, hashToken(ctx.pepper, rawToken), expiresAt, now]
      );
      await auditEvent(ctx.pool, req, 'enrollment_token.issued', id, { expires_at: expiresAt.toISOString() });
      res.status(201).json({
        server_id: id,
        token: rawToken,
        expires_at: expiresAt.toISOString(),
        warning: 'Copy this one-time token now. It expires in 15 minutes and is valid for a single enrollment.',
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/agent-token', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT (agent_token_hash IS NOT NULL) AS configured,
                agent_token_created_at AS created_at,
                agent_token_revoked_at AS revoked_at
         FROM servers WHERE id = $1`,
        [id]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  });

  router.delete('/servers/:id/agent-token', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rowCount } = await ctx.pool.query(
        `UPDATE servers SET agent_token_hash = NULL, agent_token_revoked_at = now() WHERE id = $1`,
        [id]
      );
      if (rowCount === 0) return res.status(404).json({ error: 'server not found' });
      await auditEvent(ctx.pool, req, 'agent_token.revoked', id, {});
      res.json({ status: 'revoked', server_id: id });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/metrics/latest', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT last_seen, (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) AS revoked
         FROM servers WHERE id = $1`,
        [id]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const payload = await buildLatestPayload(
        ctx.pool,
        id,
        { lastSeen: rows[0].last_seen, revoked: rows[0].revoked },
        ctx.cfg,
        new Date()
      );
      if (!payload) return res.status(404).json({ error: 'no telemetry received yet' });
      res.json(payload);
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/metrics/history', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      let plan;
      try {
        plan = planHistory(
          String(req.query.range || ''),
          req.query.from ? String(req.query.from) : '',
          req.query.to ? String(req.query.to) : '',
          new Date(),
          ctx.cfg.rawRetentionMs
        );
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }
      const history = await queryHistoryMetrics(ctx.pool, id, plan);
      res.json(history);
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/metrics/stream', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });

      res.setHeader('Content-Type', 'text/event-stream');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      res.flushHeaders?.();
      res.write('retry: 5000\n\n');

      let closed = false;
      const sendUpdate = async () => {
        if (closed) return;
        try {
          const { rows: srows } = await ctx.pool.query(
            `SELECT last_seen, (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) AS revoked
             FROM servers WHERE id = $1`,
            [id]
          );
          if (srows.length === 0) return;
          const now = new Date();
          const st = { lastSeen: srows[0].last_seen, revoked: srows[0].revoked };
          const payload = await buildLatestPayload(ctx.pool, id, st, ctx.cfg, now);
          const event = payload ? 'metrics' : 'status';
          const data = payload || {
            server_id: id,
            status: resolveStatus(st.lastSeen, st.revoked, now.getTime(), ctx.cfg),
            metrics: null,
          };
          if (!closed) {
            res.write(`event: ${event}\nid: ${now.getTime()}\ndata: ${JSON.stringify(data)}\n\n`);
          }
        } catch {
          // ignore transient stream query error
        }
      };

      const unsubscribe = ctx.hub ? ctx.hub.subscribe(id, sendUpdate) : () => {};
      await sendUpdate();

      const statusTimer = setInterval(sendUpdate, 5000);
      const keepAliveTimer = setInterval(() => {
        if (!closed) res.write(': keep-alive\n\n');
      }, 15_000);

      req.on('close', () => {
        closed = true;
        clearInterval(statusTimer);
        clearInterval(keepAliveTimer);
        unsubscribe();
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/servers/:id/status', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT last_seen, (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) AS revoked
         FROM servers WHERE id = $1`,
        [id]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const lastSeen = rows[0].last_seen ? new Date(rows[0].last_seen) : null;
      const now = new Date();
      const out = {
        server_id: id,
        status: resolveStatus(lastSeen, Boolean(rows[0].revoked), now.getTime(), ctx.cfg),
        agent_disconnected: Boolean(rows[0].revoked),
        last_seen: lastSeen ? lastSeen.toISOString() : null,
        online_window_seconds: Math.floor(ctx.cfg.onlineWindowMs / 1000),
        offline_after_seconds: Math.floor(ctx.cfg.offlineAfterMs / 1000),
        checked_at: now.toISOString(),
      };
      if (lastSeen) {
        out.heartbeat_age_seconds = Math.floor((now.getTime() - lastSeen.getTime()) / 1000);
      }
      res.json(out);
    } catch (err) {
      next(err);
    }
  });

  // Settings & profile
  router.get('/servers/:id/settings', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT * FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      res.json(formatSettingsRow(rows[0]));
    } catch (err) {
      next(err);
    }
  });

  router.put('/servers/:id/settings', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows: existing } = await ctx.pool.query('SELECT id FROM servers WHERE id = $1', [id]);
      if (existing.length === 0) return res.status(404).json({ error: 'server not found' });

      const checked = validateServerSettings(req.body || {});
      if (typeof checked === 'string') return res.status(422).json({ error: checked });
      const v = checked.value;

      const { rows } = await ctx.pool.query(
        `UPDATE servers
         SET name = $1, tags = $2::jsonb, environment = $3, description = $4, notes = $5,
             telemetry_interval_seconds = $6, agent_log_level = $7,
             cpu_alert_percent = $8, memory_alert_percent = $9, disk_alert_percent = $10,
             display_hostname = $11, purpose = $12, server_group = $13, provider = $14,
             location = $15, extra_ips = $16::jsonb, timezone = $17, file_roots = $18::jsonb,
             restrictions = $19::jsonb, maintenance_window = $20, backup_preference = $21,
             settings_updated_at = now()
         WHERE id = $22
         RETURNING *`,
        [
          v.name,
          JSON.stringify(v.tags),
          v.environment,
          v.description,
          v.notes,
          v.telemetry_interval_seconds,
          v.agent_log_level,
          v.cpu_alert_percent,
          v.memory_alert_percent,
          v.disk_alert_percent,
          v.hostname,
          v.purpose,
          v.server_group,
          v.provider,
          v.location,
          JSON.stringify(v.extra_ips),
          v.timezone,
          JSON.stringify(v.file_roots),
          JSON.stringify(v.restrictions),
          v.maintenance_window,
          v.backup_preference,
          id,
        ]
      );

      await auditEvent(ctx.pool, req, 'server.settings.updated', id, { name: v.name });
      res.json(formatSettingsRow(rows[0]));
    } catch (err) {
      next(err);
    }
  });

  // Power management
  router.get('/servers/:id/power', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(
        'SELECT * FROM server_reboot_events WHERE server_id = $1 ORDER BY created_at DESC LIMIT 20',
        [id]
      );
      res.json({ events: rows });
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/power', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const body = req.body || {};
      const action = String(body.action || '').toLowerCase();
      if (action !== 'reboot' && action !== 'shutdown') {
        return res.status(400).json({ error: 'action must be reboot or shutdown' });
      }
      const delay = Number(body.delay_seconds ?? 0);
      const reason = String(body.reason || '').trim();
      const opRes = await enqueueOperationFromRequest(ctx, req, id, {
        type: `system.${action}`,
        params: { delay_seconds: delay, reason },
        confirm: Boolean(body.confirm),
      });

      const { rows: srvRows } = await ctx.pool.query('SELECT boot_time FROM servers WHERE id = $1', [id]);
      const bootBefore = srvRows[0]?.boot_time || null;
      const now = new Date();
      const scheduledFor = delay > 0 ? new Date(now.getTime() + delay * 1000) : null;
      const evId = newUuid();

      const { rows: evRows } = await ctx.pool.query(
        `INSERT INTO server_reboot_events(
           id, server_id, type, reason, initiated_by, operation_id, delay_seconds,
           status, phase, message, boot_time_before, scheduled_for, created_at, updated_at
         )
         VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9,$10,$11,$12,$12)
         RETURNING *`,
        [
          evId,
          id,
          action,
          reason,
          actorFromReq(req),
          opRes.operation.id,
          delay,
          scheduledFor ? 'scheduled' : 'dispatched',
          scheduledFor ? `scheduled for ${scheduledFor.toISOString()}` : `${action} command queued`,
          bootBefore,
          scheduledFor,
          now,
        ]
      );

      res.status(202).json({ event: evRows[0], operation: opRes.operation });
    } catch (err) {
      if (err.httpStatus) return res.status(err.httpStatus).json({ error: err.message });
      next(err);
    }
  });

  router.post('/servers/:id/power/cancel', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT * FROM server_reboot_events
         WHERE server_id = $1 AND status = 'pending' AND offline_at IS NULL
         ORDER BY created_at DESC LIMIT 1`,
        [id]
      );
      if (rows.length === 0) {
        return res.status(409).json({ error: 'no scheduled power operation can be cancelled' });
      }
      const target = rows[0];
      const opRes = await enqueueOperationFromRequest(ctx, req, id, {
        type: 'system.cancel_shutdown',
        params: {},
        confirm: true,
      });

      const { rows: updated } = await ctx.pool.query(
        `UPDATE server_reboot_events
         SET status = 'cancelled', phase = 'cancelled', message = $1, completed_at = now(), updated_at = now()
         WHERE id = $2 RETURNING *`,
        [`cancelled by ${actorFromReq(req)}`, target.id]
      );
      res.json({ event: updated[0], operation: opRes.operation });
    } catch (err) {
      if (err.httpStatus) return res.status(err.httpStatus).json({ error: err.message });
      next(err);
    }
  });

  // Agent updates
  router.get('/servers/:id/agent/releases', requireAdmin, async (req, res, next) => {
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT agent_version, arch FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const srv = rows[0];
      const arch = normalizeArch(srv.arch);
      const resp = {
        current_version: srv.agent_version || '',
        arch,
        repo: releasesRepo(),
        releases: [],
        update_available: false,
      };
      try {
        const list = await fetchAgentReleases(req.query.refresh === '1');
        resp.releases = list.map(({ assets, ...rest }) => rest);
        for (const rel of resp.releases) {
          if (rel.prerelease || (arch && !rel.checksums[arch])) continue;
          resp.latest = rel;
          resp.update_available = compareVersions(rel.tag, srv.agent_version) > 0;
          break;
        }
      } catch (err) {
        resp.error = `could not load releases: ${err.message}`;
      }
      res.json(resp);
    } catch (err) {
      next(err);
    }
  });

  router.post('/servers/:id/agent/update', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin', 'operator'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'server not found' });
    try {
      const { rows } = await ctx.pool.query('SELECT agent_version, arch FROM servers WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'server not found' });
      const srv = rows[0];
      const arch = normalizeArch(srv.arch);
      if (!arch) {
        return res.status(422).json({ error: 'the agent has not reported a supported architecture (amd64 or arm64)' });
      }
      const version = String(req.body?.version || '').trim();
      const confirm = Boolean(req.body?.confirm);

      let list;
      try {
        list = await fetchAgentReleases(false);
      } catch (err) {
        return res.status(502).json({ error: `could not load releases: ${err.message}` });
      }
      const rel = list.find((r) => r.tag === version);
      if (!rel) return res.status(404).json({ error: 'release not found' });
      if (compareVersions(rel.tag, srv.agent_version) <= 0) {
        return res.status(409).json({ error: `the agent already runs ${srv.agent_version}, which is not older than ${rel.tag}` });
      }
      const sha256 = rel.checksums?.[arch];
      if (!sha256) return res.status(422).json({ error: `this release has no verified binary for ${arch}` });

      const opRes = await enqueueOperationFromRequest(ctx, req, id, {
        type: 'agent.update',
        params: { version: rel.tag, asset: AGENT_RELEASE_ASSETS[arch], sha256 },
        confirm,
      });
      res.status(opRes.status).json(opRes.operation);
    } catch (err) {
      if (err.httpStatus) return res.status(err.httpStatus).json({ error: err.message });
      next(err);
    }
  });

  return router;
}
