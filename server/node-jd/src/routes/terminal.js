import crypto from 'node:crypto';
import net from 'node:net';
import express from 'express';
import ssh2Pkg from 'ssh2';
import { WebSocket, WebSocketServer } from 'ws';
import { isAllowedOrigin } from '../config.js';
import { actorFromReq, auditEvent, requireRole } from '../middleware/auth.js';
import {
  RateLimiter,
  clientKey,
  hashToken,
  isUuid,
  newUuid,
  randomHex,
} from '../utils/crypto.js';
import { SERVER_COLS, formatServerRow } from '../utils/storeHelpers.js';

const { Client: SSHClient, utils: sshUtils } = ssh2Pkg;

const TICKET_TTL_MS = 30 * 1000;
const SSH_DIAL_TIMEOUT_MS = 10 * 1000;
const WS_READ_LIMIT = 64 * 1024;
const INPUT_BYTES_PER_SEC = 64 * 1024;
const INPUT_BURST_BYTES = 256 * 1024;
const SESSION_LIST_LIMIT = 50;
const KEEPALIVE_INTERVAL_MS = 30 * 1000;
const MAX_CREDENTIAL_BYTES = 16 * 1024;

const SSH_COLS = `server_id, host, port, username, auth_method,
  COALESCE(host_key_algorithm, '') AS host_key_algorithm,
  COALESCE(host_key_fingerprint, '') AS host_key_fingerprint,
  COALESCE(host_key_trusted_by, '') AS host_key_trusted_by,
  host_key_trusted_at, updated_by, updated_at`;

function formatSSHRow(row) {
  return {
    server_id: row.server_id,
    host: row.host,
    port: row.port,
    username: row.username,
    auth_method: row.auth_method,
    host_key_algorithm: row.host_key_algorithm || undefined,
    host_key_fingerprint: row.host_key_fingerprint || undefined,
    host_key_trusted_by: row.host_key_trusted_by || undefined,
    host_key_trusted_at: row.host_key_trusted_at || undefined,
    updated_by: row.updated_by,
    updated_at: row.updated_at,
  };
}

export function clampDim(v, def) {
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n) || n <= 0) return def;
  if (n > 500) return 500;
  return n;
}

export function parseHostKeyInfo(keyBuffer) {
  const buf = Buffer.isBuffer(keyBuffer) ? keyBuffer : Buffer.from(keyBuffer);
  let algorithm = 'unknown';
  if (buf.length >= 4) {
    const len = buf.readUInt32BE(0);
    if (len > 0 && 4 + len <= buf.length) {
      algorithm = buf.subarray(4, 4 + len).toString('utf8');
    }
  }
  const fingerprint =
    'SHA256:' + crypto.createHash('sha256').update(buf).digest('base64').replace(/=+$/, '');
  return { algorithm, fingerprint };
}

const PEM_BLOCK_RE =
  /-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----([\s\S]*?)-----END ((?:[A-Z0-9]+ )*PRIVATE KEY)-----/;

function pkcs8ToSSHFormat(pem) {
  const privObj = crypto.createPrivateKey({ key: pem, format: "pem" });
  if (privObj.asymmetricKeyType === "rsa") {
    return privObj.export({ type: "pkcs1", format: "pem" });
  }
  if (privObj.asymmetricKeyType === "ec") {
    return privObj.export({ type: "sec1", format: "pem" });
  }
  if (privObj.asymmetricKeyType === "ed25519") {
    const pubObj = crypto.createPublicKey(privObj);
    const pkcs8 = privObj.export({ type: "pkcs8", format: "der" });
    const spki = pubObj.export({ type: "spki", format: "der" });
    const seed = pkcs8.subarray(pkcs8.length - 32);
    const pub = spki.subarray(spki.length - 32);
    const strBuf = (val) => {
      const b = Buffer.isBuffer(val) ? val : Buffer.from(val, "utf8");
      const len = Buffer.alloc(4);
      len.writeUInt32BE(b.length, 0);
      return Buffer.concat([len, b]);
    };
    const u32 = (n) => {
      const b = Buffer.alloc(4);
      b.writeUInt32BE(n, 0);
      return b;
    };
    const algo = Buffer.from("ssh-ed25519");
    const pubBlob = Buffer.concat([strBuf(algo), strBuf(pub)]);
    const check = crypto.randomBytes(4);
    const privUnpadded = Buffer.concat([
      check,
      check,
      strBuf(algo),
      strBuf(pub),
      strBuf(Buffer.concat([seed, pub])),
      strBuf(""),
    ]);
    const padLen = (8 - (privUnpadded.length % 8)) % 8;
    const pad = Buffer.alloc(padLen);
    for (let i = 0; i < padLen; i++) pad[i] = i + 1;
    const privBlob = Buffer.concat([privUnpadded, pad]);
    const full = Buffer.concat([
      Buffer.from("openssh-key-v1\0"),
      strBuf("none"),
      strBuf("none"),
      strBuf(Buffer.alloc(0)),
      u32(1),
      strBuf(pubBlob),
      strBuf(privBlob),
    ]);
    const b64 = full.toString("base64");
    const lines = ["-----BEGIN OPENSSH PRIVATE KEY-----"];
    for (let i = 0; i < b64.length; i += 70) lines.push(b64.slice(i, i + 70));
    lines.push("-----END OPENSSH PRIVATE KEY-----");
    return lines.join("\n") + "\n";
  }
  return pem;
}

export function normalizePrivateKey(secret) {
  const s = String(secret || "").replace(/\r\n/g, "\n").trim();
  const m = s.match(PEM_BLOCK_RE);
  if (!m || m[1] !== m[3]) {
    return s;
  }
  const label = m[1];
  const body = m[2];
  if (body.includes(":")) {
    return m[0];
  }
  const compact = body.replace(/\s+/g, "");
  const width = label === "OPENSSH PRIVATE KEY" ? 70 : 64;
  const lines = [`-----BEGIN ${label}-----`];
  for (let i = 0; i < compact.length; i += width) {
    lines.push(compact.slice(i, i + width));
  }
  lines.push(`-----END ${label}-----`);
  const canonical = lines.join("\n") + "\n";
  if (label === "PRIVATE KEY") {
    try {
      return pkcs8ToSSHFormat(canonical);
    } catch {
      return canonical;
    }
  }
  return canonical;
}

export function validateSSHSecret(authMethod, secret) {
  if (!secret || String(secret).length === 0) {
    return "credential is required";
  }
  if (Buffer.byteLength(String(secret), "utf8") > MAX_CREDENTIAL_BYTES) {
    return "credential too large";
  }
  if (authMethod === "password") {
    return null;
  }
  if (authMethod === "private_key") {
    const raw = String(secret || "");
    if (/ENCRYPTED|Proc-Type:\s*4,ENCRYPTED/i.test(raw)) {
      return "encrypted private keys are not supported; remove the passphrase first";
    }
    const normalized = normalizePrivateKey(raw);
    const parsed = sshUtils.parseKey(normalized);
    if (parsed instanceof Error) {
      const msg = parsed.message || "";
      if (/passphrase|encrypted/i.test(msg)) {
        return "encrypted private keys are not supported; remove the passphrase first";
      }
      return "invalid private key: paste an unencrypted OpenSSH (BEGIN OPENSSH PRIVATE KEY) or PEM (BEGIN PRIVATE KEY / BEGIN RSA PRIVATE KEY) key";
    }
    if (!parsed) {
      return "invalid private key";
    }
    if (parsed.isPrivateKey && !parsed.isPrivateKey()) {
      return "public keys are not accepted; paste a private key";
    }
    return null;
  }
  return "unsupported auth method";
}

export function validateSSHInput(body) {
  const host = String(body?.host || '').trim();
  const username = String(body?.username || '').trim();
  const port = Number(body?.port || 22);
  const authMethod = String(body?.auth_method || '').trim();
  const secret = typeof body?.secret === 'string' ? body.secret : '';

  if (!host || host.length > 253 || /[ /\\@\t\r\n]/.test(host)) {
    return { error: 'a valid host name or IP address is required' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { error: 'port must be between 1 and 65535' };
  }
  if (!username || username.length > 64 || /[ :@/\\\t\r\n]/.test(username)) {
    return { error: 'a valid SSH username is required' };
  }
  if (authMethod !== 'password' && authMethod !== 'private_key') {
    return { error: 'auth_method must be password or private_key' };
  }
  if (Buffer.byteLength(secret, 'utf8') > MAX_CREDENTIAL_BYTES) {
    return { error: 'credential too large' };
  }
  return {
    value: {
      host,
      port,
      username,
      auth_method: authMethod,
      secret,
    },
  };
}

export function terminalLimitsFromEnv(env = process.env) {
  const limits = {
    max_sessions_per_user: 4,
    max_sessions_per_server: 8,
    idle_timeout_ms: 15 * 60 * 1000,
    max_duration_ms: 8 * 60 * 60 * 1000,
    max_output_bytes: 512 * 1024 * 1024,
  };
  const perUser = Number.parseInt(env.TERMINAL_MAX_SESSIONS_PER_USER || '', 10);
  if (Number.isInteger(perUser) && perUser > 0) limits.max_sessions_per_user = perUser;
  const perServer = Number.parseInt(env.TERMINAL_MAX_SESSIONS_PER_SERVER || '', 10);
  if (Number.isInteger(perServer) && perServer > 0) limits.max_sessions_per_server = perServer;
  const maxOutput = Number.parseInt(env.TERMINAL_MAX_OUTPUT_BYTES || '', 10);
  if (Number.isInteger(maxOutput) && maxOutput > 0) limits.max_output_bytes = maxOutput;
  return {
    ...limits,
    idle_timeout_seconds: Math.floor(limits.idle_timeout_ms / 1000),
    max_duration_seconds: Math.floor(limits.max_duration_ms / 1000),
  };
}

class TermManager {
  constructor() {
    this.sessions = new Map();
  }

  reserve(sess, limits) {
    let byUser = 0;
    let byServer = 0;
    for (const x of this.sessions.values()) {
      if (x.actor === sess.actor) byUser++;
      if (x.serverId === sess.serverId) byServer++;
    }
    if (byUser >= limits.max_sessions_per_user) {
      return 'maximum concurrent terminal sessions reached for your account';
    }
    if (byServer >= limits.max_sessions_per_server) {
      return 'maximum concurrent terminal sessions reached for this server';
    }
    this.sessions.set(sess.id, sess);
    return null;
  }

  release(id) {
    this.sessions.delete(id);
  }

  get(id) {
    return this.sessions.get(id) || null;
  }

  countServer(serverId) {
    let n = 0;
    for (const x of this.sessions.values()) {
      if (x.serverId === serverId) n++;
    }
    return n;
  }

  isLive(id) {
    return this.sessions.has(id);
  }
}

class ByteBucket {
  constructor(rate, burst) {
    this.rate = rate;
    this.burst = burst;
    this.tokens = burst;
    this.lastMs = Date.now();
  }

  take(n, nowMs = Date.now()) {
    const elapsedSec = Math.max(0, (nowMs - this.lastMs) / 1000);
    this.tokens = Math.min(this.burst, this.tokens + elapsedSec * this.rate);
    this.lastMs = nowMs;
    if (n > this.tokens) return false;
    this.tokens -= n;
    return true;
  }
}

function tcpReachable(host, port, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

export function scanSSHHostKey({ host, port, timeoutMs = SSH_DIAL_TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    const conn = new SSHClient();
    let captured = null;
    let settled = false;

    const finish = (err, info) => {
      if (settled) return;
      settled = true;
      try {
        conn.end();
        conn.destroy();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else resolve(info);
    };

    const timer = setTimeout(() => {
      finish(new Error('SSH scan timed out'));
    }, timeoutMs);

    conn.on('error', (err) => {
      clearTimeout(timer);
      if (captured) {
        finish(null, captured);
      } else {
        finish(err);
      }
    });

    conn.on('close', () => {
      clearTimeout(timer);
      if (captured) {
        finish(null, captured);
      } else {
        finish(new Error('connection closed before host key exchange'));
      }
    });

    conn.connect({
      host,
      port,
      username: 'hostkit-probe',
      readyTimeout: timeoutMs,
      hostVerifier: (keyBuf) => {
        captured = parseHostKeyInfo(keyBuf);
        return false; // Reject intentionally right after capturing host key
      },
      tryKeyboard: false,
    });
  });
}

export function dialSSH({
  host,
  port,
  username,
  authMethod,
  secret,
  fingerprint,
  timeoutMs = SSH_DIAL_TIMEOUT_MS,
}) {
  return new Promise((resolve, reject) => {
    if (!fingerprint) {
      const err = new Error('SSH host key is not trusted; scan and trust the host key first');
      err.code = 'HOSTKEY_NOT_TRUSTED';
      return reject(err);
    }

    const conn = new SSHClient();
    let settled = false;
    let mismatchErr = null;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        conn.destroy();
        reject(new Error('SSH connection timed out'));
      }
    }, timeoutMs);

    conn.on('ready', () => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        resolve(conn);
      }
    });

    conn.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        conn.destroy();
        reject(mismatchErr || err);
      }
    });

    conn.on('keyboard-interactive', (_name, _inst, _lang, prompts, finish) => {
      if (authMethod === 'password') {
        finish(prompts.map(() => secret));
      } else {
        finish([]);
      }
    });

    const connectOpts = {
      host,
      port,
      username,
      readyTimeout: timeoutMs,
      tryKeyboard: authMethod === 'password',
      hostVerifier: (keyBuf) => {
        const info = parseHostKeyInfo(keyBuf);
        if (info.fingerprint !== fingerprint) {
          mismatchErr = new Error(
            `HOST KEY MISMATCH: server presented ${info.fingerprint} (${info.algorithm}), expected ${fingerprint}. Connection refused; verify the server before re-pinning.`
          );
          mismatchErr.code = 'HOSTKEY_MISMATCH';
          return false;
        }
        return true;
      },
    };

    if (authMethod === 'password') {
      connectOpts.password = secret;
    } else if (authMethod === 'private_key') {
      connectOpts.privateKey = normalizePrivateKey(secret);
    }

    conn.connect(connectOpts);
  });
}

function formatSSHError(err) {
  const msg = String(err?.message || err || 'unknown error');
  if (err?.code === 'HOSTKEY_MISMATCH' || err?.code === 'HOSTKEY_NOT_TRUSTED') {
    return msg;
  }
  if (/All configured authentication methods failed|authentication/i.test(msg)) {
    return 'SSH authentication failed for the configured user';
  }
  return `SSH connection failed: ${msg}`;
}

export function createTerminalRouter(ctx, requireAdmin) {
  const router = express.Router();
  if (!ctx.terms) ctx.terms = new TermManager();
  if (!ctx.termLimits) ctx.termLimits = terminalLimitsFromEnv();
  if (!ctx.ticketLimit) ctx.ticketLimit = new RateLimiter(0.5, 10);

  const mayManageSSH = ['admin', 'super_admin'];
  const mayOpenTerminal = ['admin', 'operator', 'super_admin'];

  function sealerOrError(res) {
    if (!ctx.sshSealer) {
      res.status(503).json({
        error: ctx.sshSealerErr?.message || 'SSH_CREDENTIAL_KEY is not configured on the API',
      });
      return null;
    }
    return ctx.sshSealer;
  }

  async function requireServer(req, res) {
    const id = String(req.params.id || '').trim();
    if (!isUuid(id)) {
      res.status(400).json({ error: 'invalid server id' });
      return null;
    }
    const { rows } = await ctx.pool.query(
      `SELECT ${SERVER_COLS} FROM servers WHERE id = $1 LIMIT 1`,
      [id]
    );
    if (rows.length === 0) {
      res.status(404).json({ error: 'server not found' });
      return null;
    }
    return rows[0];
  }

  async function loadSSHTarget(serverId) {
    if (!ctx.sshSealer) {
      throw new Error('SSH_CREDENTIAL_KEY is not configured on the API');
    }
    const { rows } = await ctx.pool.query(
      `SELECT ${SSH_COLS}, secret_ciphertext FROM server_ssh_config WHERE server_id = $1`,
      [serverId]
    );
    if (rows.length === 0) {
      throw new Error('SSH is not configured for this server');
    }
    const row = rows[0];
    let secret;
    try {
      secret = ctx.sshSealer.open(row.secret_ciphertext, serverId).toString('utf8');
    } catch {
      throw new Error('stored credential cannot be decrypted (was SSH_CREDENTIAL_KEY rotated?)');
    }
    return {
      cfg: formatSSHRow(row),
      target: {
        host: row.host,
        port: row.port,
        username: row.username,
        authMethod: row.auth_method,
        secret,
        fingerprint: row.host_key_fingerprint || '',
      },
    };
  }

  // Expose helper for WebSocket upgrade
  ctx._loadSSHTarget = loadSSHTarget;

  // GET /servers/:id/ssh
  router.get('/servers/:id/ssh', requireAdmin, async (req, res, next) => {
    try {
      const srv = await requireServer(req, res);
      if (!srv) return;
      const { rows } = await ctx.pool.query(
        `SELECT ${SSH_COLS} FROM server_ssh_config WHERE server_id = $1`,
        [srv.id]
      );
      if (rows.length === 0) {
        return res.json({
          configured: false,
          credential_key_configured: Boolean(ctx.sshSealer),
        });
      }
      return res.json({
        configured: true,
        config: formatSSHRow(rows[0]),
        credential_key_configured: Boolean(ctx.sshSealer),
      });
    } catch (err) {
      next(err);
    }
  });

  // PUT /servers/:id/ssh
  router.put('/servers/:id/ssh', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayManageSSH)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;
      const sealer = sealerOrError(res);
      if (!sealer) return;

      const parsed = validateSSHInput(req.body || {});
      if (parsed.error) {
        return res.status(400).json({ error: parsed.error });
      }
      const input = parsed.value;
      const existingRes = await ctx.pool.query(
        `SELECT ${SSH_COLS} FROM server_ssh_config WHERE server_id = $1`,
        [srv.id]
      );
      const existing = existingRes.rows[0] || null;

      let sealed = null;
      if (input.secret) {
        const errMsg = validateSSHSecret(input.auth_method, input.secret);
        if (errMsg) return res.status(400).json({ error: errMsg });
        const rawSecret =
          input.auth_method === 'private_key' ? normalizePrivateKey(input.secret) : input.secret;
        sealed = sealer.seal(rawSecret, srv.id);
      } else if (!existing) {
        return res.status(400).json({ error: 'a password or private key is required' });
      } else if (existing.auth_method !== input.auth_method) {
        return res
          .status(400)
          .json({ error: 'changing the authentication method requires a new credential' });
      }

      const actor = actorFromReq(req);
      let updatedRow;
      if (!sealed) {
        const { rows } = await ctx.pool.query(
          `UPDATE server_ssh_config
           SET host_key_algorithm = CASE WHEN host = $2 AND port = $3 THEN host_key_algorithm END,
               host_key_fingerprint = CASE WHEN host = $2 AND port = $3 THEN host_key_fingerprint END,
               host_key_trusted_by = CASE WHEN host = $2 AND port = $3 THEN host_key_trusted_by END,
               host_key_trusted_at = CASE WHEN host = $2 AND port = $3 THEN host_key_trusted_at END,
               host = $2, port = $3, username = $4, auth_method = $5,
               updated_by = $6, updated_at = now()
           WHERE server_id = $1
           RETURNING ${SSH_COLS}`,
          [srv.id, input.host, input.port, input.username, input.auth_method, actor]
        );
        updatedRow = rows[0];
      } else {
        const { rows } = await ctx.pool.query(
          `INSERT INTO server_ssh_config (server_id, host, port, username, auth_method, secret_ciphertext, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (server_id) DO UPDATE SET
             host_key_algorithm = CASE WHEN server_ssh_config.host = EXCLUDED.host AND server_ssh_config.port = EXCLUDED.port THEN server_ssh_config.host_key_algorithm END,
             host_key_fingerprint = CASE WHEN server_ssh_config.host = EXCLUDED.host AND server_ssh_config.port = EXCLUDED.port THEN server_ssh_config.host_key_fingerprint END,
             host_key_trusted_by = CASE WHEN server_ssh_config.host = EXCLUDED.host AND server_ssh_config.port = EXCLUDED.port THEN server_ssh_config.host_key_trusted_by END,
             host_key_trusted_at = CASE WHEN server_ssh_config.host = EXCLUDED.host AND server_ssh_config.port = EXCLUDED.port THEN server_ssh_config.host_key_trusted_at END,
             host = EXCLUDED.host, port = EXCLUDED.port, username = EXCLUDED.username,
             auth_method = EXCLUDED.auth_method, secret_ciphertext = EXCLUDED.secret_ciphertext,
             updated_by = EXCLUDED.updated_by, updated_at = now()
           RETURNING ${SSH_COLS}`,
          [srv.id, input.host, input.port, input.username, input.auth_method, sealed, actor]
        );
        updatedRow = rows[0];
      }

      const cfg = formatSSHRow(updatedRow);
      await auditEvent(ctx.pool, req, 'ssh.config.update', srv.id, {
        host: cfg.host,
        port: cfg.port,
        username: cfg.username,
        auth_method: cfg.auth_method,
        credential_rotated: Boolean(sealed),
        host_key_reset: Boolean(existing?.host_key_fingerprint && !cfg.host_key_fingerprint),
      });

      return res.json({
        configured: true,
        config: cfg,
        credential_key_configured: true,
      });
    } catch (err) {
      next(err);
    }
  });

  // DELETE /servers/:id/ssh
  router.delete('/servers/:id/ssh', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayManageSSH)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;
      const result = await ctx.pool.query(
        'DELETE FROM server_ssh_config WHERE server_id = $1',
        [srv.id]
      );
      if (result.rowCount === 0) {
        return res.status(404).json({ error: 'SSH is not configured' });
      }
      await auditEvent(ctx.pool, req, 'ssh.config.delete', srv.id, {});
      return res.json({ deleted: true });
    } catch (err) {
      next(err);
    }
  });

  // POST /servers/:id/ssh/scan
  router.post('/servers/:id/ssh/scan', requireAdmin, async (req, res, next) => {
    try {
      const srv = await requireServer(req, res);
      if (!srv) return;
      const { rows } = await ctx.pool.query(
        `SELECT ${SSH_COLS} FROM server_ssh_config WHERE server_id = $1`,
        [srv.id]
      );
      if (rows.length === 0) {
        return res.status(404).json({ error: 'SSH is not configured' });
      }
      const cfg = rows[0];
      let hk;
      try {
        hk = await scanSSHHostKey({ host: cfg.host, port: cfg.port });
      } catch (err) {
        return res.status(502).json({ error: `host key scan failed: ${err.message}` });
      }
      await auditEvent(ctx.pool, req, 'ssh.hostkey.scan', srv.id, hk);
      return res.json({
        host_key: hk,
        pinned: cfg.host_key_fingerprint || '',
        matches_pinned: Boolean(cfg.host_key_fingerprint && cfg.host_key_fingerprint === hk.fingerprint),
      });
    } catch (err) {
      next(err);
    }
  });

  // POST /servers/:id/ssh/trust
  router.post('/servers/:id/ssh/trust', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayManageSSH)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;
      const fingerprint = String(req.body?.fingerprint || '').trim();
      if (!fingerprint.startsWith('SHA256:')) {
        return res.status(400).json({ error: 'fingerprint (SHA256:...) is required' });
      }
      const { rows } = await ctx.pool.query(
        `SELECT ${SSH_COLS} FROM server_ssh_config WHERE server_id = $1`,
        [srv.id]
      );
      if (rows.length === 0) {
        return res.status(404).json({ error: 'SSH is not configured' });
      }
      const cfg = rows[0];
      let hk;
      try {
        hk = await scanSSHHostKey({ host: cfg.host, port: cfg.port });
      } catch (err) {
        return res.status(502).json({ error: `host key scan failed: ${err.message}` });
      }
      if (hk.fingerprint !== fingerprint) {
        await auditEvent(ctx.pool, req, 'ssh.hostkey.trust_rejected', srv.id, {
          submitted: fingerprint,
          presented: hk.fingerprint,
        });
        return res.status(409).json({
          error: 'the server now presents a different host key; re-scan and verify before trusting',
        });
      }
      const updated = await ctx.pool.query(
        `UPDATE server_ssh_config
         SET host_key_algorithm = NULLIF($2, ''),
             host_key_fingerprint = NULLIF($3, ''),
             host_key_trusted_by = NULLIF($4, ''),
             host_key_trusted_at = CASE WHEN $3 = '' THEN NULL ELSE now() END,
             updated_at = now()
         WHERE server_id = $1
         RETURNING ${SSH_COLS}`,
        [srv.id, hk.algorithm, hk.fingerprint, actorFromReq(req)]
      );
      await auditEvent(ctx.pool, req, 'ssh.hostkey.trust', srv.id, hk);
      return res.json({
        configured: true,
        config: formatSSHRow(updated.rows[0]),
        credential_key_configured: Boolean(ctx.sshSealer),
      });
    } catch (err) {
      next(err);
    }
  });

  // DELETE /servers/:id/ssh/trust
  router.delete('/servers/:id/ssh/trust', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayManageSSH)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;
      const { rows } = await ctx.pool.query(
        `UPDATE server_ssh_config
         SET host_key_algorithm = NULL,
             host_key_fingerprint = NULL,
             host_key_trusted_by = NULL,
             host_key_trusted_at = NULL,
             updated_at = now()
         WHERE server_id = $1
         RETURNING ${SSH_COLS}`,
        [srv.id]
      );
      if (rows.length === 0) {
        return res.status(404).json({ error: 'SSH is not configured' });
      }
      await auditEvent(ctx.pool, req, 'ssh.hostkey.revoke', srv.id, {});
      return res.json({
        configured: true,
        config: formatSSHRow(rows[0]),
        credential_key_configured: Boolean(ctx.sshSealer),
      });
    } catch (err) {
      next(err);
    }
  });

  // POST /servers/:id/ssh/test
  router.post('/servers/:id/ssh/test', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayOpenTerminal)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;

      let loaded;
      try {
        loaded = await loadSSHTarget(srv.id);
      } catch (err) {
        return res.status(400).json({ error: err.message });
      }

      const start = Date.now();
      try {
        const client = await dialSSH(loaded.target);
        const latencyMs = Date.now() - start;
        const serverVersion = client._sock?.serverIdent || 'SSH-2.0';
        client.end();
        await auditEvent(ctx.pool, req, 'ssh.test', srv.id, { ok: true });
        return res.json({ ok: true, latency_ms: latencyMs, server_version: serverVersion });
      } catch (err) {
        const msg = formatSSHError(err);
        await auditEvent(ctx.pool, req, 'ssh.test', srv.id, { ok: false, error: msg });
        return res.json({ ok: false, error: msg });
      }
    } catch (err) {
      next(err);
    }
  });

  // GET /servers/:id/terminal/status
  router.get('/servers/:id/terminal/status', requireAdmin, async (req, res, next) => {
    try {
      const srv = await requireServer(req, res);
      if (!srv) return;
      const formatted = formatServerRow(srv, ctx.cfg, Date.now());
      const { rows } = await ctx.pool.query(
        `SELECT ${SSH_COLS} FROM server_ssh_config WHERE server_id = $1`,
        [srv.id]
      );
      let ssh = { configured: false };
      if (rows.length > 0) {
        const c = rows[0];
        const reachable = await tcpReachable(c.host, c.port);
        ssh = {
          configured: true,
          host: c.host,
          port: c.port,
          username: c.username,
          host_key_trusted: Boolean(c.host_key_fingerprint),
          fingerprint: c.host_key_fingerprint || '',
          reachable,
        };
      }
      const role = req.authUser?.role || 'super_admin';
      return res.json({
        server: { id: formatted.id, name: formatted.name, host: formatted.host },
        agent: {
          status: formatted.status,
          last_seen: formatted.last_seen,
          version: formatted.agent_version,
        },
        ssh,
        credential_key_configured: Boolean(ctx.sshSealer),
        active_sessions: ctx.terms.countServer(srv.id),
        limits: {
          max_sessions_per_user: ctx.termLimits.max_sessions_per_user,
          max_sessions_per_server: ctx.termLimits.max_sessions_per_server,
          max_output_bytes: ctx.termLimits.max_output_bytes,
          idle_timeout_seconds: ctx.termLimits.idle_timeout_seconds,
          max_duration_seconds: ctx.termLimits.max_duration_seconds,
        },
        can_open: mayOpenTerminal.includes(role),
        can_manage: mayManageSSH.includes(role),
        actor: actorFromReq(req),
      });
    } catch (err) {
      next(err);
    }
  });

  // POST /servers/:id/terminal/tickets
  router.post('/servers/:id/terminal/tickets', requireAdmin, async (req, res, next) => {
    try {
      if (!requireRole(req, res, mayOpenTerminal)) return;
      const srv = await requireServer(req, res);
      if (!srv) return;
      const actor = actorFromReq(req);
      const rate = ctx.ticketLimit.allow(actor);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(rate.waitMs / 1000)));
        return res.status(429).json({ error: 'too many terminal sessions requested; slow down' });
      }
      const { rows } = await ctx.pool.query(
        'SELECT 1 FROM server_ssh_config WHERE server_id = $1',
        [srv.id]
      );
      if (rows.length === 0) {
        return res.status(400).json({ error: 'SSH is not configured for this server' });
      }
      const ticket = randomHex(32);
      const expiresAt = new Date(Date.now() + TICKET_TTL_MS);
      await ctx.pool
        .query("DELETE FROM terminal_tickets WHERE expires_at < now() - interval '1 hour'")
        .catch(() => {});
      await ctx.pool.query(
        `INSERT INTO terminal_tickets (ticket_hash, server_id, actor, expires_at)
         VALUES ($1, $2, $3, $4)`,
        [hashToken(ctx.pepper, ticket), srv.id, actor, expiresAt]
      );
      return res.status(201).json({
        ticket,
        expires_at: expiresAt.toISOString(),
        path: `/api/v1/servers/${srv.id}/terminal/ws`,
      });
    } catch (err) {
      next(err);
    }
  });

  // GET /servers/:id/terminal/sessions
  router.get('/servers/:id/terminal/sessions', requireAdmin, async (req, res, next) => {
    try {
      const srv = await requireServer(req, res);
      if (!srv) return;
      const { rows } = await ctx.pool.query(
        `SELECT id, server_id, actor, remote_addr, started_at, ended_at,
                COALESCE(end_reason, '') AS end_reason, bytes_in, bytes_out
         FROM terminal_sessions
         WHERE server_id = $1
         ORDER BY started_at DESC
         LIMIT $2`,
        [srv.id, SESSION_LIST_LIMIT]
      );
      return res.json({
        sessions: rows.map((s) => ({
          id: s.id,
          server_id: s.server_id,
          actor: s.actor,
          remote_addr: s.remote_addr,
          started_at: s.started_at,
          ended_at: s.ended_at || undefined,
          end_reason: s.end_reason || undefined,
          bytes_in: Number(s.bytes_in || 0),
          bytes_out: Number(s.bytes_out || 0),
          live: !s.ended_at && ctx.terms.isLive(s.id),
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  // POST /servers/:id/terminal/sessions/:sid/terminate
  router.post('/servers/:id/terminal/sessions/:sid/terminate', requireAdmin, async (req, res, next) => {
    try {
      const srv = await requireServer(req, res);
      if (!srv) return;
      const sid = String(req.params.sid || '').trim();
      const s = ctx.terms.get(sid);
      if (!s || s.serverId !== srv.id) {
        return res.status(404).json({ error: 'session is not active on this API instance' });
      }
      const actor = actorFromReq(req);
      const role = req.authUser?.role || 'super_admin';
      if (s.actor !== actor && role !== 'admin' && role !== 'super_admin') {
        return res
          .status(403)
          .json({ error: 'only the session owner or an administrator can terminate it' });
      }
      s.cancel(`terminated by ${actor}`);
      await auditEvent(ctx.pool, req, 'terminal.session.terminate', srv.id, {
        session_id: sid,
        owner: s.actor,
      });
      return res.json({ terminated: true });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

export function attachTerminalWS(httpServer, ctx) {
  if (!ctx.terms) ctx.terms = new TermManager();
  if (!ctx.termLimits) ctx.termLimits = terminalLimitsFromEnv();

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: WS_READ_LIMIT,
  });

  function sendJSON(ws, obj) {
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(JSON.stringify(obj));
      } catch {
        // ignore
      }
    }
  }

  function rejectUpgrade(socket, statusCode, message) {
    try {
      socket.write(
        `HTTP/1.1 ${statusCode} ${message}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n${JSON.stringify({ error: message })}`
      );
    } catch {
      // ignore
    }
    socket.destroy();
  }

  httpServer.on('upgrade', async (req, socket, head) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const m = url.pathname.match(/^\/api\/v1\/servers\/([^/]+)\/terminal\/ws$/);
      if (!m) {
        return rejectUpgrade(socket, 404, 'Not Found');
      }

      const origin = req.headers.origin;
      if (origin && !isAllowedOrigin(origin, process.env.CORS_ORIGINS || '')) {
        return rejectUpgrade(socket, 403, 'Forbidden Origin');
      }

      const serverId = m[1];
      if (!isUuid(serverId)) {
        return rejectUpgrade(socket, 400, 'Invalid server id');
      }

      const ticket = url.searchParams.get('ticket') || '';
      if (ticket.length !== 64) {
        return rejectUpgrade(socket, 401, 'ticket required');
      }

      const consumed = await ctx.pool.query(
        `UPDATE terminal_tickets
         SET used_at = now()
         WHERE ticket_hash = $1 AND server_id = $2 AND used_at IS NULL AND expires_at > now()
         RETURNING actor`,
        [hashToken(ctx.pepper, ticket), serverId]
      );
      if (consumed.rows.length === 0) {
        return rejectUpgrade(socket, 401, 'ticket invalid, expired or already used');
      }
      const actor = consumed.rows[0].actor;

      const cols = clampDim(url.searchParams.get('cols'), 80);
      const rows = clampDim(url.searchParams.get('rows'), 24);
      const sessId = newUuid();

      let sshClient = null;
      let shellStream = null;
      let wsRef = null;
      let closed = false;
      let bytesIn = 0;
      let bytesOut = 0;
      let lastActivityMs = Date.now();
      const startedAt = Date.now();
      const remoteAddr = clientKey({
        ip: req.socket.remoteAddress,
        socket: req.socket,
      });

      const cleanup = async (reason = 'closed') => {
        if (closed) return;
        closed = true;
        ctx.terms.release(sessId);
        if (keepaliveTimer) clearInterval(keepaliveTimer);
        if (maxTimer) clearTimeout(maxTimer);
        try {
          shellStream?.end();
          shellStream?.destroy();
        } catch {
          // ignore
        }
        try {
          sshClient?.end();
          sshClient?.destroy();
        } catch {
          // ignore
        }
        if (wsRef && wsRef.readyState === WebSocket.OPEN) {
          sendJSON(wsRef, { type: 'exit', reason });
          try {
            wsRef.close(1000, String(reason).slice(0, 100));
          } catch {
            // ignore
          }
        }
        try {
          await ctx.pool.query(
            `UPDATE terminal_sessions
             SET ended_at = now(), end_reason = $2, bytes_in = $3, bytes_out = $4
             WHERE id = $1 AND ended_at IS NULL`,
            [sessId, reason, bytesIn, bytesOut]
          );
        } catch {
          // ignore
        }
        try {
          await ctx.pool.query(
            `INSERT INTO audit_events(actor, action, server_id, metadata)
             VALUES ($1, 'terminal.session.end', $2, $3::jsonb)`,
            [
              actor,
              serverId,
              JSON.stringify({
                session_id: sessId,
                remote_addr: remoteAddr,
                reason,
                bytes_in: bytesIn,
                bytes_out: bytesOut,
                duration_seconds: Math.floor((Date.now() - startedAt) / 1000),
              }),
            ]
          );
        } catch {
          // ignore
        }
      };

      let keepaliveTimer = null;
      let maxTimer = null;

      const sessObj = {
        id: sessId,
        serverId,
        actor,
        started: startedAt,
        cancel: (reason) => {
          cleanup(reason || 'terminated');
        },
      };
      const reserveErr = ctx.terms.reserve(sessObj, ctx.termLimits);
      if (reserveErr) {
        return rejectUpgrade(socket, 429, reserveErr);
      }

      wss.handleUpgrade(req, socket, head, async (ws) => {
        wsRef = ws;
        try {
          if (!ctx._loadSSHTarget) {
            throw new Error('SSH broker unavailable');
          }
          const loaded = await ctx._loadSSHTarget(serverId);
          sshClient = await dialSSH(loaded.target);

          shellStream = await new Promise((resolve, reject) => {
            sshClient.shell(
              { term: 'xterm-256color', cols, rows },
              (err, stream) => {
                if (err) reject(err);
                else resolve(stream);
              }
            );
          });

          await ctx.pool
            .query(
              `INSERT INTO terminal_sessions (id, server_id, actor, remote_addr)
               VALUES ($1, $2, $3, $4)`,
              [sessId, serverId, actor, remoteAddr]
            )
            .catch(() => {});

          await ctx.pool
            .query(
              `INSERT INTO audit_events(actor, action, server_id, metadata)
               VALUES ($1, 'terminal.session.start', $2, $3::jsonb)`,
              [
                actor,
                serverId,
                JSON.stringify({
                  session_id: sessId,
                  remote_addr: remoteAddr,
                  ssh_user: loaded.cfg.username,
                  host: loaded.cfg.host,
                  transport: 'ssh',
                }),
              ]
            )
            .catch(() => {});

          sendJSON(ws, {
            type: 'ready',
            session_id: sessId,
            user: loaded.cfg.username,
            host: loaded.cfg.host,
            port: loaded.cfg.port,
            transport: 'ssh',
            idle_timeout_seconds: ctx.termLimits.idle_timeout_seconds,
            max_duration_seconds: ctx.termLimits.max_duration_seconds,
          });

          const bucket = new ByteBucket(INPUT_BYTES_PER_SEC, INPUT_BURST_BYTES);

          shellStream.on('data', (chunk) => {
            if (closed) return;
            bytesOut += chunk.length;
            if (bytesOut > ctx.termLimits.max_output_bytes) {
              cleanup('output limit exceeded');
              return;
            }
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(chunk, { binary: true });
            }
          });

          shellStream.stderr?.on('data', (chunk) => {
            if (closed) return;
            bytesOut += chunk.length;
            if (bytesOut > ctx.termLimits.max_output_bytes) {
              cleanup('output limit exceeded');
              return;
            }
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(chunk, { binary: true });
            }
          });

          shellStream.on('close', () => {
            cleanup('shell exited');
          });

          ws.on('message', (data, isBinary) => {
            if (closed) return;
            lastActivityMs = Date.now();
            if (!isBinary) {
              try {
                const ctrl = JSON.parse(data.toString('utf8'));
                if (ctrl.type === 'resize') {
                  shellStream.setWindow(clampDim(ctrl.rows, 24), clampDim(ctrl.cols, 80), 0, 0);
                } else if (ctrl.type === 'ping') {
                  sendJSON(ws, { type: 'pong' });
                }
              } catch {
                // ignore malformed control JSON
              }
              return;
            }
            const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
            if (!bucket.take(buf.length)) {
              sendJSON(ws, { type: 'error', message: 'input rate limit exceeded; input dropped' });
              return;
            }
            bytesIn += buf.length;
            shellStream.write(buf);
          });

          ws.on('close', () => cleanup('client disconnected'));
          ws.on('error', () => cleanup('client disconnected'));

          keepaliveTimer = setInterval(() => {
            if (closed) return;
            if (Date.now() - lastActivityMs > ctx.termLimits.idle_timeout_ms) {
              cleanup('idle timeout');
              return;
            }
            if (ws.readyState === WebSocket.OPEN) {
              try {
                ws.ping();
              } catch {
                // ignore
              }
            }
          }, KEEPALIVE_INTERVAL_MS);

          maxTimer = setTimeout(() => {
            cleanup('maximum session duration reached');
          }, ctx.termLimits.max_duration_ms);
        } catch (err) {
          const msg = formatSSHError(err);
          const action =
            err?.code === 'HOSTKEY_MISMATCH' ? 'ssh.hostkey.mismatch' : 'terminal.session.failed';
          await ctx.pool
            .query(
              `INSERT INTO audit_events(actor, action, server_id, metadata)
               VALUES ($1, $2, $3, $4::jsonb)`,
              [
                actor,
                action,
                serverId,
                JSON.stringify({ session_id: sessId, remote_addr: remoteAddr, error: msg }),
              ]
            )
            .catch(() => {});
          sendJSON(ws, { type: 'error', message: msg });
          await cleanup('ssh connect failed');
        }
      });
    } catch (err) {
      console.error('terminal ws upgrade error:', err);
      rejectUpgrade(socket, 500, 'Internal Server Error');
    }
  });

  return wss;
}
