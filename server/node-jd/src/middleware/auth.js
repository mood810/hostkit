import { isAllowedOrigin } from '../config.js';
import { clientKey, constantEqual, hashToken, isUuid } from '../utils/crypto.js';

export const SESSION_COOKIE_NAME = 'hostkit_token';
export const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

export function parseCookies(header = '') {
  const out = {};
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

export function extractBearer(req) {
  const h = req.get('authorization') || '';
  if (h.length > 7 && h.slice(0, 7).toLowerCase() === 'bearer ') {
    return h.slice(7).trim();
  }
  return '';
}

export function extractToken(req) {
  const b = extractBearer(req);
  if (b) return b;
  const x = (req.get('x-auth-token') || '').trim();
  if (x) return x;
  const cookies = parseCookies(req.headers.cookie || '');
  return (cookies[SESSION_COOKIE_NAME] || '').trim();
}

export function corsMiddleware(rawOrigins = process.env.CORS_ORIGINS || '') {
  return (req, res, next) => {
    const origin = req.get('origin');
    if (origin && isAllowedOrigin(origin, rawOrigins)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Accept, Authorization, Content-Type, X-Agent-Token, X-Server-ID, X-Auth-Token, Idempotency-Key'
      );
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      return res.status(204).end();
    }
    return next();
  };
}

export function createRequireAdmin(ctx) {
  return async (req, res, next) => {
    const token = extractToken(req);
    if (!token) {
      return res.status(401).json({ error: 'authentication required' });
    }
    const tokenHash = hashToken(ctx.pepper, token);

    try {
      if (ctx.pool) {
        const { rows } = await ctx.pool.query(
          `SELECT s.id AS session_id, s.expires_at,
                  u.id, u.username, u.email, u.display_name, u.given_name, u.surname,
                  u.role, u.active, u.must_change_password, u.created_at, u.updated_at
           FROM user_sessions s
           JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = $1 AND s.expires_at > now() AND u.active = true
           LIMIT 1`,
          [tokenHash]
        );
        if (rows.length > 0) {
          req.authUser = rows[0];
          req.authTokenHash = tokenHash;
          return next();
        }
      }

      if (ctx.adminTokenHash && constantEqual(tokenHash, ctx.adminTokenHash)) {
        req.authUser = null;
        req.isStaticAdmin = true;
        return next();
      }

      return res.status(401).json({ error: 'session expired or invalid' });
    } catch (err) {
      return next(err);
    }
  };
}

export function requireRole(req, res, allowedRoles) {
  if (!req.authUser) {
    // Static ADMIN_API_TOKEN is treated as super_admin
    return true;
  }
  if (allowedRoles.includes(req.authUser.role)) {
    return true;
  }
  res.status(403).json({ error: 'your role does not allow this action' });
  return false;
}

export async function authenticateAgent(ctx, req, res, bodyServerId = '') {
  const ip = clientKey(req);
  if (ctx.authFailLimit) {
    const { allowed, waitMs } = ctx.authFailLimit.allow(ip);
    if (!allowed) {
      res.setHeader('Retry-After', String(Math.ceil(waitMs / 1000)));
      res.status(429).json({ error: 'too many failed authentication attempts' });
      return null;
    }
  }

  let token = (req.get('x-agent-token') || '').trim();
  if (!token) token = extractBearer(req);
  const headerId = (req.get('x-server-id') || '').trim();
  const serverId = headerId || String(bodyServerId || '').trim();

  if (headerId && bodyServerId && headerId !== bodyServerId) {
    res.status(400).json({ error: 'server id in header does not match payload' });
    return null;
  }
  if (!token || !isUuid(serverId)) {
    res.status(401).json({ error: 'invalid agent credentials' });
    return null;
  }

  const { rows } = await ctx.pool.query(
    'SELECT agent_token_hash FROM servers WHERE id = $1 LIMIT 1',
    [serverId]
  );
  if (rows.length === 0 || !rows[0].agent_token_hash) {
    res.status(401).json({ error: 'invalid agent credentials' });
    return null;
  }

  const expectedHash = rows[0].agent_token_hash;
  if (!constantEqual(expectedHash, hashToken(ctx.pepper, token))) {
    res.status(401).json({ error: 'invalid agent credentials' });
    return null;
  }

  if (ctx.authFailLimit) ctx.authFailLimit.refund(ip);
  return serverId;
}

export function actorFromReq(req) {
  if (req.authUser) {
    return req.authUser.email || req.authUser.username;
  }
  for (const h of ['x-forwarded-email', 'x-forwarded-user', 'x-auth-request-email']) {
    const v = (req.get(h) || '').trim();
    if (v && v.length <= 255) return v;
  }
  return 'admin';
}

export async function auditEvent(pool, req, action, serverId = null, meta = {}) {
  if (!pool) return;
  const enriched = {
    ...(meta || {}),
    ...(req ? { remote_addr: clientKey(req) } : {}),
  };
  const actor = req ? actorFromReq(req) : 'system';
  try {
    await pool.query(
      `INSERT INTO audit_events(actor, action, server_id, metadata) VALUES($1, $2, $3, $4::jsonb)`,
      [actor, action, serverId || null, JSON.stringify(enriched)]
    );
  } catch (err) {
    console.warn(`audit ${action} ${serverId || ''}:`, err.message);
  }
}

export function notFoundHandler(req, res) {
  res.status(404).json({ error: 'not found' });
}

export function errorHandler(err, req, res, _next) {
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'request payload too large' });
  }
  if (err && err instanceof SyntaxError && 'body' in err) {
    return res.status(400).json({ error: 'invalid JSON body' });
  }
  console.error('unhandled error:', err);
  return res.status(500).json({ error: 'internal server error' });
}
