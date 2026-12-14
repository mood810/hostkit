import bcrypt from 'bcryptjs';
import { Router } from 'express';
import {
  auditEvent,
  requireRole,
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
} from '../middleware/auth.js';
import {
  clientKey,
  hashToken,
  isUuid,
  isValidEmail,
  newUuid,
  randomHex,
} from '../utils/crypto.js';

const BCRYPT_ROUNDS = 10;
const USER_ROLES = ['super_admin', 'admin', 'operator', 'viewer'];

function buildDisplayName(displayName, givenName, surname, email) {
  const d = String(displayName || '').trim();
  if (d) return d;
  const full = `${String(givenName || '').trim()} ${String(surname || '').trim()}`.trim();
  if (full) return full;
  const at = String(email || '').indexOf('@');
  return at > 0 ? email.slice(0, at) : email;
}

export function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    display_name: u.display_name,
    given_name: u.given_name,
    surname: u.surname,
    role: u.role,
    active: Boolean(u.active),
    must_change_password: Boolean(u.must_change_password),
    created_at: u.created_at,
    updated_at: u.updated_at,
  };
}

function setSessionCookie(res, req, token, expiresAt) {
  const isHttps = req.secure || req.get('x-forwarded-proto')?.toLowerCase() === 'https';
  res.cookie(SESSION_COOKIE_NAME, token, {
    path: '/',
    expires: expiresAt,
    maxAge: Math.floor(SESSION_TTL_MS / 1000),
    httpOnly: true,
    sameSite: 'lax',
    secure: Boolean(isHttps),
  });
}

function clearSessionCookie(res, req) {
  const isHttps = req.secure || req.get('x-forwarded-proto')?.toLowerCase() === 'https';
  res.clearCookie(SESSION_COOKIE_NAME, {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: Boolean(isHttps),
  });
}

async function issueSession(ctx, req, userId) {
  const token = randomHex(32);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);
  await ctx.pool.query(
    `INSERT INTO user_sessions(id, token_hash, user_id, expires_at, created_at, ip_address, user_agent)
     VALUES($1, $2, $3, $4, $5, $6, $7)`,
    [
      newUuid(),
      hashToken(ctx.pepper, token),
      userId,
      expiresAt,
      now,
      clientKey(req),
      req.get('user-agent') || '',
    ]
  );
  return { token, expiresAt };
}

export async function seedInitialAdmin(pool) {
  const email = String(process.env.INITIAL_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.INITIAL_ADMIN_PASSWORD || '';
  if (!email || !password) return;

  const { rows } = await pool.query('SELECT EXISTS (SELECT 1 FROM users) AS exists');
  if (rows[0]?.exists) return;

  if (!isValidEmail(email)) {
    throw new Error('INITIAL_ADMIN_EMAIL must be a valid email address');
  }
  if (password.length < 8) {
    throw new Error('INITIAL_ADMIN_PASSWORD must be at least 8 characters');
  }

  const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const now = new Date();
  await pool.query(
    `INSERT INTO users(id, username, email, password_hash, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at)
     VALUES($1, $2, $3, $4, $5, '', '', 'super_admin', true, false, $6, $6)`,
    [newUuid(), email, email, hash, buildDisplayName('', '', '', email), now]
  );
  console.log(`Seeded initial super_admin user: ${email}`);
}

export function createAuthRouter(ctx, requireAdmin) {
  const router = Router();

  // Public setup & login routes
  router.get('/auth/setup', async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT EXISTS (SELECT 1 FROM users) AS exists');
      res.json({ needs_setup: !rows[0]?.exists });
    } catch (err) {
      next(err);
    }
  });

  router.post('/auth/setup', async (req, res, next) => {
    try {
      const { rows } = await ctx.pool.query('SELECT EXISTS (SELECT 1 FROM users) AS exists');
      if (rows[0]?.exists) {
        return res.status(403).json({ error: 'initial setup has already been completed' });
      }

      const body = req.body || {};
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!isValidEmail(email)) {
        return res.status(400).json({ error: 'a valid email is required' });
      }
      if (password.length < 8) {
        return res.status(400).json({ error: 'password must be at least 8 characters' });
      }

      const username = String(body.username || '').trim().toLowerCase() || email;
      const givenName = String(body.given_name || '').trim();
      const surname = String(body.surname || '').trim();
      const displayName = buildDisplayName(body.display_name, givenName, surname, email);
      const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
      const now = new Date();
      const id = newUuid();

      const { rows: inserted } = await ctx.pool.query(
        `INSERT INTO users(id, username, email, password_hash, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at)
         VALUES($1, $2, $3, $4, $5, $6, $7, 'super_admin', true, false, $8, $8)
         RETURNING id, username, email, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at`,
        [id, username, email, hash, displayName, givenName, surname, now]
      );

      const user = inserted[0];
      const { token, expiresAt } = await issueSession(ctx, req, user.id);
      setSessionCookie(res, req, token, expiresAt);
      await auditEvent(ctx.pool, req, 'auth.setup', null, { email: user.email });

      res.status(201).json({
        token,
        expires_at: expiresAt.toISOString(),
        user: publicUser(user),
      });
    } catch (err) {
      if (err.code === '23505') {
        return res.status(409).json({ error: 'email or username already exists' });
      }
      next(err);
    }
  });

  router.post('/auth/login', async (req, res, next) => {
    try {
      const ip = clientKey(req);
      if (ctx.authFailLimit) {
        const { allowed, waitMs } = ctx.authFailLimit.allow(ip);
        if (!allowed) {
          res.setHeader('Retry-After', String(Math.ceil(waitMs / 1000)));
          return res.status(429).json({ error: 'too many failed login attempts' });
        }
      }

      const body = req.body || {};
      const identifier = String(body.email || body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!identifier || !password) {
        return res.status(400).json({ error: 'email and password are required' });
      }

      const { rows } = await ctx.pool.query(
        `SELECT id, username, email, password_hash, display_name, given_name, surname,
                role, active, must_change_password, created_at, updated_at
         FROM users
         WHERE LOWER(email) = $1 OR LOWER(username) = $1
         LIMIT 1`,
        [identifier]
      );

      if (rows.length === 0) {
        return res.status(401).json({ error: 'invalid email or password' });
      }

      const user = rows[0];
      if (!user.active) {
        return res.status(403).json({ error: 'account is disabled' });
      }

      const ok = await bcrypt.compare(password, user.password_hash);
      if (!ok) {
        return res.status(401).json({ error: 'invalid email or password' });
      }

      if (ctx.authFailLimit) ctx.authFailLimit.refund(ip);

      const { token, expiresAt } = await issueSession(ctx, req, user.id);
      setSessionCookie(res, req, token, expiresAt);
      await auditEvent(ctx.pool, req, 'auth.login', null, { email: user.email });

      res.json({
        token,
        expires_at: expiresAt.toISOString(),
        user: publicUser(user),
      });
    } catch (err) {
      next(err);
    }
  });

  // Protected session & user routes
  router.get('/auth/me', requireAdmin, (req, res) => {
    if (!req.authUser) {
      return res.json({
        user: {
          id: 'static-admin',
          username: 'admin',
          email: 'admin@your-domain.com',
          display_name: 'Administrator',
          role: 'super_admin',
          active: true,
          must_change_password: false,
        },
      });
    }
    return res.json({ user: publicUser(req.authUser) });
  });

  router.post('/auth/logout', requireAdmin, async (req, res, next) => {
    try {
      if (req.authTokenHash) {
        await ctx.pool.query('DELETE FROM user_sessions WHERE token_hash = $1', [req.authTokenHash]);
      }
      clearSessionCookie(res, req);
      await auditEvent(ctx.pool, req, 'auth.logout', null, {});
      res.json({ status: 'ok' });
    } catch (err) {
      next(err);
    }
  });

  const handleChangePassword = async (req, res, next) => {
    try {
      if (!req.authUser) {
        return res.status(400).json({ error: 'cannot change password for static API token' });
      }
      const body = req.body || {};
      const currentPassword = String(body.current_password || body.old_password || '');
      const newPassword = String(body.new_password || body.password || '');
      if (newPassword.length < 8) {
        return res.status(400).json({ error: 'new password must be at least 8 characters' });
      }

      const { rows } = await ctx.pool.query('SELECT password_hash FROM users WHERE id = $1', [req.authUser.id]);
      if (rows.length === 0) {
        return res.status(404).json({ error: 'user not found' });
      }
      if (currentPassword) {
        const match = await bcrypt.compare(currentPassword, rows[0].password_hash);
        if (!match) return res.status(401).json({ error: 'current password is incorrect' });
      } else if (!req.authUser.must_change_password) {
        return res.status(400).json({ error: 'current_password is required' });
      }

      const newHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
      await ctx.pool.query(
        'UPDATE users SET password_hash = $1, must_change_password = false, updated_at = now() WHERE id = $2',
        [newHash, req.authUser.id]
      );
      await auditEvent(ctx.pool, req, 'auth.password_changed', null, { user_id: req.authUser.id });
      res.json({ status: 'ok' });
    } catch (err) {
      next(err);
    }
  };

  router.post('/auth/change-password', requireAdmin, handleChangePassword);
  router.post('/auth/update-password', requireAdmin, handleChangePassword);

  // User management
  router.get('/users', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    try {
      const { rows } = await ctx.pool.query(
        `SELECT id, username, email, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at
         FROM users ORDER BY created_at ASC`
      );
      res.json({ users: rows.map(publicUser) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/users', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    try {
      const body = req.body || {};
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!isValidEmail(email)) return res.status(400).json({ error: 'a valid email is required' });
      if (password.length < 8) return res.status(400).json({ error: 'password must be at least 8 characters' });

      let role = String(body.role || 'admin').trim().toLowerCase();
      if (!USER_ROLES.includes(role)) role = 'admin';
      if (role === 'super_admin' && req.authUser && req.authUser.role !== 'super_admin') {
        return res.status(403).json({ error: 'only super administrators may grant super administrator role' });
      }

      const username = String(body.username || '').trim().toLowerCase() || email;
      const givenName = String(body.given_name || '').trim();
      const surname = String(body.surname || '').trim();
      const displayName = buildDisplayName(body.display_name, givenName, surname, email);
      const active = body.active !== undefined ? Boolean(body.active) : true;
      const mustChange = Boolean(body.must_change_password);
      const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
      const now = new Date();

      const { rows } = await ctx.pool.query(
        `INSERT INTO users(id, username, email, password_hash, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
         RETURNING id, username, email, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at`,
        [newUuid(), username, email, hash, displayName, givenName, surname, role, active, mustChange, now]
      );
      const created = publicUser(rows[0]);
      await auditEvent(ctx.pool, req, 'user.created', null, { user_id: created.id, email: created.email, role: created.role });
      res.status(201).json(created);
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'email or username already in use' });
      next(err);
    }
  });

  router.get('/users/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    if (!isUuid(req.params.id)) return res.status(404).json({ error: 'user not found' });
    try {
      const { rows } = await ctx.pool.query(
        `SELECT id, username, email, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at
         FROM users WHERE id = $1`,
        [req.params.id]
      );
      if (rows.length === 0) return res.status(404).json({ error: 'user not found' });
      res.json(publicUser(rows[0]));
    } catch (err) {
      next(err);
    }
  });

  const handleUpdateUser = async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'user not found' });

    try {
      const { rows } = await ctx.pool.query('SELECT * FROM users WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'user not found' });
      const target = { ...rows[0] };
      const body = req.body || {};

      if (req.authUser && target.role === 'super_admin' && req.authUser.role !== 'super_admin' && req.authUser.id !== target.id) {
        return res.status(403).json({ error: 'only super administrators may edit a super administrator' });
      }

      if (body.email !== undefined) {
        const cleanEmail = String(body.email).trim().toLowerCase();
        if (!isValidEmail(cleanEmail)) return res.status(400).json({ error: 'a valid email is required' });
        if (cleanEmail !== target.email.toLowerCase()) {
          const dup = await ctx.pool.query('SELECT id FROM users WHERE LOWER(email) = $1 AND id <> $2', [cleanEmail, id]);
          if (dup.rows.length > 0) return res.status(409).json({ error: 'a user with this email already exists' });
          target.email = cleanEmail;
          if (body.username === undefined) target.username = cleanEmail;
        }
      }

      if (body.username !== undefined) {
        const u = String(body.username).trim().toLowerCase();
        if (!u) return res.status(400).json({ error: 'username cannot be empty' });
        target.username = u;
      }

      if (body.display_name !== undefined) target.display_name = String(body.display_name).trim();
      if (body.given_name !== undefined) target.given_name = String(body.given_name).trim();
      if (body.surname !== undefined) target.surname = String(body.surname).trim();

      if (body.role !== undefined) {
        let role = String(body.role).trim().toLowerCase();
        if (!USER_ROLES.includes(role)) role = 'admin';
        if (role === 'super_admin' && req.authUser && req.authUser.role !== 'super_admin') {
          return res.status(403).json({ error: 'only super administrators may grant super administrator role' });
        }
        if (target.role === 'super_admin' && role !== 'super_admin' && target.active) {
          const cnt = await ctx.pool.query(`SELECT COUNT(*)::int AS n FROM users WHERE role = 'super_admin' AND active = true`);
          if ((cnt.rows[0]?.n || 0) <= 1) {
            return res.status(400).json({ error: 'cannot demote the last active super administrator' });
          }
        }
        target.role = role;
      }

      if (body.active !== undefined) {
        const nextActive = Boolean(body.active);
        if (req.authUser && req.authUser.id === target.id && !nextActive) {
          return res.status(400).json({ error: 'cannot disable your own account' });
        }
        if (!nextActive && target.role === 'super_admin' && target.active) {
          const cnt = await ctx.pool.query(`SELECT COUNT(*)::int AS n FROM users WHERE role = 'super_admin' AND active = true`);
          if ((cnt.rows[0]?.n || 0) <= 1) {
            return res.status(400).json({ error: 'cannot disable the last active super administrator' });
          }
        }
        target.active = nextActive;
      }

      let passwordUpdated = false;
      if (body.password && String(body.password).trim() !== '') {
        if (String(body.password).length < 8) {
          return res.status(400).json({ error: 'password must be at least 8 characters' });
        }
        target.password_hash = await bcrypt.hash(String(body.password), BCRYPT_ROUNDS);
        passwordUpdated = true;
      }

      if (body.must_change_password !== undefined) {
        target.must_change_password = Boolean(body.must_change_password);
      }

      if (!target.display_name) {
        target.display_name = buildDisplayName('', target.given_name, target.surname, target.email);
      }

      const { rows: updated } = await ctx.pool.query(
        `UPDATE users
         SET username = $1, email = $2, password_hash = $3, display_name = $4,
             given_name = $5, surname = $6, role = $7, active = $8,
             must_change_password = $9, updated_at = now()
         WHERE id = $10
         RETURNING id, username, email, display_name, given_name, surname, role, active, must_change_password, created_at, updated_at`,
        [
          target.username,
          target.email,
          target.password_hash,
          target.display_name,
          target.given_name,
          target.surname,
          target.role,
          target.active,
          target.must_change_password,
          id,
        ]
      );

      if (!target.active || passwordUpdated) {
        await ctx.pool.query('DELETE FROM user_sessions WHERE user_id = $1', [id]);
      }

      await auditEvent(ctx.pool, req, 'user.updated', null, {
        user_id: id,
        email: target.email,
        role: target.role,
        active: target.active,
      });
      res.json(publicUser(updated[0]));
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'email or username already in use' });
      next(err);
    }
  };

  router.put('/users/:id', requireAdmin, handleUpdateUser);
  router.patch('/users/:id', requireAdmin, handleUpdateUser);

  router.delete('/users/:id', requireAdmin, async (req, res, next) => {
    if (!requireRole(req, res, ['super_admin', 'admin'])) return;
    const id = req.params.id;
    if (!isUuid(id)) return res.status(404).json({ error: 'user not found' });

    try {
      const { rows } = await ctx.pool.query('SELECT * FROM users WHERE id = $1', [id]);
      if (rows.length === 0) return res.status(404).json({ error: 'user not found' });
      const target = rows[0];

      if (req.authUser) {
        if (req.authUser.id === id) return res.status(400).json({ error: 'cannot delete your own account' });
        if (target.role === 'super_admin' && req.authUser.role !== 'super_admin') {
          return res.status(403).json({ error: 'only super administrators may delete a super administrator' });
        }
      }
      if (target.role === 'super_admin' && target.active) {
        const cnt = await ctx.pool.query(`SELECT COUNT(*)::int AS n FROM users WHERE role = 'super_admin' AND active = true`);
        if ((cnt.rows[0]?.n || 0) <= 1) {
          return res.status(400).json({ error: 'cannot delete the last active super administrator' });
        }
      }

      await ctx.pool.query('DELETE FROM user_sessions WHERE user_id = $1', [id]);
      await ctx.pool.query('DELETE FROM users WHERE id = $1', [id]);
      await auditEvent(ctx.pool, req, 'user.deleted', null, { user_id: id, email: target.email });
      res.json({ status: 'ok', message: 'user deleted' });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
