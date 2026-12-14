import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  defaultMonitoringConfig,
  getVersionInfo,
  isAllowedOrigin,
  loadMonitoringConfig,
  parseDurationMs,
  parseListenAddr,
  readVersion,
} from '../src/config.js';
import {
  classifyIP,
  compareVersions,
  constantEqual,
  hashToken,
  isUuid,
  isValidEmail,
  normalizeArch,
  parseSemver,
  RateLimiter,
  resolveStatus,
  Sealer,
  ServerStatus,
  summarizeIPs,
} from '../src/utils/crypto.js';
import { normalizeHeartbeat, ValidationError } from '../src/utils/telemetry.js';
import {
  blockedByRestriction,
  canTransition,
  normalizeCapabilities,
  roleMayRun,
  validateAgentReport,
  getDefinition,
  validateOperation,
} from '../src/utils/operations.js';
import {
  clampDim,
  normalizePrivateKey,
  parseHostKeyInfo,
  terminalLimitsFromEnv,
  validateSSHInput,
  validateSSHSecret,
} from '../src/routes/terminal.js';
import { advanceRebootEvent } from '../src/services/maintenance.js';
import { createApp } from '../src/app.js';

// ---------------- Config tests ----------------
test('config: version, durations, monitoring defaults, CORS origins', () => {
  assert.equal(readVersion(), '0.5.3');
  const vInfo = getVersionInfo();
  assert.equal(vInfo.version, '0.5.3');
  assert.ok(vInfo.node_version.startsWith('v'));

  assert.equal(parseDurationMs('90s'), 90000);
  assert.equal(parseDurationMs('5m'), 300000);
  assert.equal(parseDurationMs('2h'), 7200000);
  assert.equal(parseDurationMs('7d'), 7 * 86400 * 1000);
  assert.ok(Number.isNaN(parseDurationMs('invalid')));

  const def = defaultMonitoringConfig();
  assert.equal(def.onlineWindowMs, 90000);
  assert.equal(def.offlineAfterMs, 300000);

  assert.throws(() =>
    loadMonitoringConfig({
      STATUS_ONLINE_WINDOW: '10m',
      STATUS_OFFLINE_AFTER: '5m',
    })
  );

  assert.deepEqual(parseListenAddr({ HTTP_ADDR: '127.0.0.1:9090' }), {
    host: '127.0.0.1',
    port: 9090,
  });

  assert.equal(isAllowedOrigin('https://your-domain.com', ''), true);
  assert.equal(isAllowedOrigin('https://hostkit.your-domain.com', ''), true);
  assert.equal(isAllowedOrigin('http://localhost:5173', ''), true);
  assert.equal(isAllowedOrigin('https://evil.example.org', ''), false);
  assert.equal(isAllowedOrigin('https://app.custom.dev', 'https://app.custom.dev'), true);
});

// ---------------- Crypto & utility tests ----------------
test('crypto: uuid, token hashing, AES-256-GCM Sealer, rate limiter, IP helpers', () => {
  const uid = crypto.randomUUID();
  assert.equal(isUuid(uid), true);
  assert.equal(isUuid('not-a-uuid'), false);

  const h1 = hashToken('pep', 'tok');
  const h2 = hashToken('pep', 'tok');
  const h3 = hashToken('pep', 'other');
  assert.equal(constantEqual(h1, h2), true);
  assert.equal(constantEqual(h1, h3), false);

  const key = crypto.randomBytes(32);
  const sealer = new Sealer(key);
  const sealed = sealer.seal('super-secret-password', uid);
  assert.ok(sealed.length >= 28);
  assert.equal(sealer.open(sealed, uid).toString('utf8'), 'super-secret-password');
  assert.throws(() => sealer.open(sealed, 'wrong-aad'));

  const corrupted = Buffer.from(sealed);
  corrupted[corrupted.length - 1] ^= 0xff;
  assert.throws(() => sealer.open(corrupted, uid));

  const rl = new RateLimiter(1, 2);
  assert.equal(rl.allow('k').allowed, true);
  assert.equal(rl.allow('k').allowed, true);
  assert.equal(rl.allow('k').allowed, false);
  rl.refund('k');
  assert.equal(rl.allow('k').allowed, true);

  const cfg = defaultMonitoringConfig();
  const now = Date.now();
  assert.equal(resolveStatus(null, false, now, cfg), ServerStatus.PENDING);
  assert.equal(resolveStatus(new Date(now - 10000), true, now, cfg), ServerStatus.DISCONNECTED);
  assert.equal(resolveStatus(new Date(now - 10000), false, now, cfg), ServerStatus.ONLINE);
  assert.equal(resolveStatus(new Date(now - 120000), false, now, cfg), ServerStatus.STALE);
  assert.equal(resolveStatus(new Date(now - 600000), false, now, cfg), ServerStatus.OFFLINE);

  assert.equal(isValidEmail('admin@your-domain.com'), true);
  assert.equal(isValidEmail('bad email@your-domain.com'), false);

  assert.equal(classifyIP('203.0.113.10'), 'public');
  assert.equal(classifyIP('10.0.1.5'), 'private');
  assert.equal(classifyIP('127.0.0.1'), 'loopback');
  const summary = summarizeIPs(['127.0.0.1', '10.0.0.5', '203.0.113.42']);
  assert.equal(summary.primary_public_ip, '203.0.113.42');
  assert.equal(summary.primary_private_ip, '10.0.0.5');
  assert.equal(summary.public_ips.length, 1);
  assert.equal(summary.private_ips.length, 1);

  assert.equal(normalizeArch('x86_64'), 'amd64');
  assert.equal(normalizeArch('aarch64'), 'arm64');
  assert.deepEqual(parseSemver('v1.2.3')?.core, [1, 2, 3]);
  assert.equal(compareVersions('v0.5.3', 'v0.5.2'), 1);
  assert.equal(compareVersions('0.5.3', '0.5.3'), 0);
});

// ---------------- Telemetry normalization tests ----------------
test('telemetry: normalizes v2 heartbeat and rejects out-of-range metrics', () => {
  const serverId = crypto.randomUUID();
  const now = new Date();
  const snap = normalizeHeartbeat({
    schema_version: 2,
    server_id: serverId,
    metrics: {
      collected_at: now.toISOString(),
      system: {
      hostname: 'web-01',
      os: 'ubuntu',
      arch: 'x86_64',
      logical_cores: 4,
      uptime_seconds: 3600,
      load1: 0.42,
      load5: 0.35,
      load15: 0.2,
    },
    cpu: { usage_percent: 22.5, iowait_percent: 1.2 },
    memory: { total_bytes: 8000000000, used_bytes: 4000000000 },
    disks: [
      { mount_point: '/', device: '/dev/vda1', total_bytes: 100000, used_bytes: 25000, used_percent: 25 },
    ],
    network: { rx_bytes_per_sec: 1000, tx_bytes_per_sec: 2000, rate_valid: true },
    },
  }, now);

  assert.equal(snap.system.hostname, 'web-01');
  assert.equal(snap.cpu.usage_percent, 22.5);
  assert.equal(snap.memory.total_bytes, 8000000000);
  assert.equal(snap.disks[0].total_bytes, 100000);

  assert.throws(
    () =>
      normalizeHeartbeat({
        schema_version: 2,
        server_id: serverId,
        metrics: { cpu: { usage_percent: 150 } },
      }, now),
    ValidationError
  );
});

// ---------------- Operations tests ----------------
test('operations: validation, RBAC roles, transitions, restrictions', () => {
  const vOk = validateOperation('service.action', { unit: 'nginx.service', action: 'restart' });
  assert.equal(vOk.request.type, 'service.action');
  assert.equal(vOk.request.params.unit, 'nginx.service');
  assert.equal(vOk.request.params.action, 'restart');

  assert.throws(() =>
    validateOperation('service.action', { unit: 'nginx; rm -rf /', action: 'restart' })
  );

  assert.equal(roleMayRun('viewer', getDefinition('system.inventory')), true);
  assert.equal(roleMayRun('viewer', getDefinition('service.action')), false);
  assert.equal(roleMayRun('operator', getDefinition('service.action')), true);
  assert.equal(roleMayRun('admin', getDefinition('system.reboot')), true);
  assert.equal(roleMayRun('super_admin', getDefinition('backup.run')), true);

  assert.equal(canTransition('queued', 'pending'), true);
  assert.equal(canTransition('pending', 'running'), true);
  assert.equal(canTransition('succeeded', 'running'), false);

  const caps = normalizeCapabilities({
    protocol_version: 1,
    operations: ['system.inventory', 'service.action'],
  });
  assert.deepEqual(caps.operations, ['service.action', 'system.inventory']);

  assert.doesNotThrow(() =>
    validateAgentReport({
      status: 'succeeded',
      progress: 100,
      output: 'restarted ok',
    })
  );

  assert.equal(blockedByRestriction('system.reboot', ['no_reboot']), 'no_reboot');
  assert.equal(blockedByRestriction('system.inventory', ['no_reboot']), '');
});

// ---------------- Terminal & SSH tests ----------------
test('terminal: SSH validation, PEM normalization, host key fingerprint, reboot tracker', () => {
  assert.equal(clampDim(0, 80), 80);
  assert.equal(clampDim(999, 80), 500);
  assert.equal(clampDim(120, 80), 120);

  const wirePrefix = Buffer.alloc(4);
  wirePrefix.writeUInt32BE(11, 0);
  const wireKey = Buffer.concat([wirePrefix, Buffer.from('ssh-ed25519'), Buffer.from('testkey')]);
  const hk = parseHostKeyInfo(wireKey);
  assert.equal(hk.algorithm, 'ssh-ed25519');
  assert.ok(hk.fingerprint.startsWith('SHA256:'));

  const demoPKCS8 =
    '  -----BEGIN PRIVATE KEY-----   MC4CAQAwBQYDK2VwBCIEICwPtKkOe3GTYy1UU2dMLgAOoGBBfYA1u2bV8UfjhQRy  -----END PRIVATE KEY----- ';
  const norm = normalizePrivateKey(demoPKCS8);
  assert.ok(norm.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----\n'));
  assert.equal(validateSSHSecret('private_key', demoPKCS8), null);
  assert.ok(validateSSHSecret('private_key', 'not-a-key'));
  assert.equal(validateSSHSecret('password', 'hunter2'), null);

  const sshIn = validateSSHInput({
    host: '10.0.0.2',
    port: 22,
    username: 'ops',
    auth_method: 'password',
    secret: 'pw',
  });
  assert.equal(sshIn.error, undefined);
  assert.equal(sshIn.value.host, '10.0.0.2');

  const limits = terminalLimitsFromEnv({ TERMINAL_MAX_SESSIONS_PER_USER: '6' });
  assert.equal(limits.max_sessions_per_user, 6);

  const t0 = new Date('2026-12-14T10:00:00Z');
  const ev = {
    id: crypto.randomUUID(),
    server_id: crypto.randomUUID(),
    type: 'reboot',
    status: 'pending',
    phase: 'dispatched',
    created_at: t0,
    boot_time_before: new Date('2026-12-10T00:00:00Z'),
  };
  const step1 = advanceRebootEvent(
    ev,
    { interval_seconds: 15, last_seen: t0, boot_time: ev.boot_time_before },
    'succeeded',
    new Date(t0.getTime() + 5000)
  );
  assert.equal(step1.changed, true);
  assert.equal(step1.event.status, 'rebooting');
  assert.equal(step1.event.phase, 'disconnecting');
});

// ---------------- HTTP API Integration Tests (mocked DB pool) ----------------
function createMockPool() {
  const state = {
    users: [],
    sessions: [],
    servers: [],
    audits: [],
  };

  const pool = {
    state,
    async query(sql, params = []) {
      const q = sql.replace(/\s+/g, ' ').trim();

      if (q.startsWith('SELECT EXISTS (SELECT 1 FROM users) AS exists')) {
        return { rows: [{ exists: state.users.length > 0 }] };
      }
      if (q.startsWith('SELECT count(*)::int AS count FROM users')) {
        return { rows: [{ count: state.users.length }] };
      }
      if (q.startsWith('INSERT INTO users(')) {
        const [id, username, email, hash, displayName, givenName, surname, now] = params;
        const row = {
          id,
          username,
          email,
          password_hash: hash,
          display_name: displayName,
          given_name: givenName,
          surname,
          role: 'super_admin',
          active: true,
          must_change_password: false,
          created_at: now,
          updated_at: now,
        };
        state.users.push(row);
        return { rows: [row], rowCount: 1 };
      }
      if (q.includes('FROM users') && q.includes('LOWER(email) = $1')) {
        const email = String(params[0] || '').toLowerCase();
        return { rows: state.users.filter((u) => u.email.toLowerCase() === email) };
      }
      if (q.startsWith('INSERT INTO user_sessions')) {
        const [id, tokenHash, userId, expiresAt] = params;
        state.sessions.push({ id, user_id: userId, token_hash: tokenHash, expires_at: expiresAt });
        return { rows: [], rowCount: 1 };
      }
      if (q.startsWith('SELECT s.id AS session_id')) {
        const tokenHash = params[0];
        const sess = state.sessions.find(
          (s) => s.token_hash === tokenHash && new Date(s.expires_at).getTime() > Date.now()
        );
        if (!sess) return { rows: [] };
        const user = state.users.find((u) => u.id === sess.user_id && u.active);
        if (!user) return { rows: [] };
        return {
          rows: [{ session_id: sess.id, expires_at: sess.expires_at, ...user }],
        };
      }
      if (q.startsWith('SELECT 1 FROM servers WHERE id')) {
        const id = params[0];
        return { rows: state.servers.filter((s) => s.id === id) };
      }
      if (q.startsWith('INSERT INTO servers')) {
        const [id, name, kind, host, os] = params;
        const row = {
          id,
          name,
          host,
          status: 'pending',
          agent_version: '',
          hostname: '',
          os: '',
          os_version: '',
          arch: '',
          ip_addresses: [],
          primary_ip: '',
          cpu_cores: 0,
          memory_total_bytes: 0,
          agent_token_revoked_at: null,
          has_agent_token: false,
          environment: 'production',
          role: 'general',
          group_id: null,
          last_seen: null,
          created_at: new Date(),
        };
        state.servers.push(row);
        return { rows: [row], rowCount: 1 };
      }
      if (q.includes('FROM servers') && q.includes('ORDER BY created_at DESC')) {
        return { rows: state.servers };
      }
      if (q.includes('FROM servers') && q.includes('agent_token_hash IS NOT NULL')) {
        return { rows: [] };
      }
      if (q.startsWith('INSERT INTO audit_events')) {
        state.audits.push(params);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return {
        query: (sql, params) => pool.query(sql, params),
        release() {},
      };
    },
  };

  return pool;
}

test('HTTP API: healthz, version, CORS, setup/login/me, servers, operations types, prometheus SD', async () => {
  const pool = createMockPool();
  const pepper = 'test-pepper-1234567890';
  const adminToken = 'a'.repeat(40);
  process.env.PROMETHEUS_SD_TOKEN = 'prom-secret-token';

  const ctx = {
    pool,
    pepper,
    cfg: defaultMonitoringConfig(),
    adminToken,
    adminTokenHash: hashToken(pepper, adminToken),
    ingestLimit: new RateLimiter(10, 20),
    authFailLimit: new RateLimiter(10, 20),
    hub: { publish() {}, subscribe() { return () => {}; } },
    startedAt: new Date(),
  };

  const app = createApp(ctx);
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  try {
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    // Healthz & version
    const hRes = await fetch(`${base}/healthz`);
    assert.equal(hRes.status, 200);
    assert.deepEqual(await hRes.json(), { status: 'ok', version: '0.5.3' });

    const vRes = await fetch(`${base}/api/v1/version`, {
      headers: { Origin: 'https://your-domain.com' },
    });
    assert.equal(vRes.status, 200);
    assert.equal(vRes.headers.get('access-control-allow-origin'), 'https://your-domain.com');

    // Unauthenticated /auth/me -> 401
    const unauthMe = await fetch(`${base}/api/v1/auth/me`);
    assert.equal(unauthMe.status, 401);

    // Auth setup status -> needs_setup: true
    const setupCheck = await fetch(`${base}/api/v1/auth/setup`);
    assert.equal(setupCheck.status, 200);
    assert.deepEqual(await setupCheck.json(), { needs_setup: true });

    // Create initial super_admin via /auth/setup
    const setupRes = await fetch(`${base}/api/v1/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@your-domain.com',
        password: 'StrongPassword123!',
        display_name: 'Root Admin',
      }),
    });
    assert.equal(setupRes.status, 201);
    const setupBody = await setupRes.json();
    assert.equal(setupBody.user.email, 'admin@your-domain.com');
    assert.equal(setupBody.user.role, 'super_admin');
    assert.ok(setupBody.token);

    // Login with email & password
    const loginRes = await fetch(`${base}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@your-domain.com',
        password: 'StrongPassword123!',
      }),
    });
    assert.equal(loginRes.status, 200);
    const loginBody = await loginRes.json();
    assert.ok(loginBody.token);

    // /auth/me with Bearer session token
    const meRes = await fetch(`${base}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(meRes.status, 200);
    const meBody = await meRes.json();
    assert.equal(meBody.user.email, 'admin@your-domain.com');

    // Create and list servers with static admin token
    const createSrv = await fetch(`${base}/api/v1/servers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ name: 'api-01', host: '10.0.1.25' }),
    });
    assert.equal(createSrv.status, 201);
    const created = await createSrv.json();
    assert.equal(created.name, 'api-01');

    const listSrv = await fetch(`${base}/api/v1/servers`, {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(listSrv.status, 200);
    const listBody = await listSrv.json();
    assert.equal(listBody.length, 1);

    // Operations catalog
    const opsRes = await fetch(`${base}/api/v1/operations/types`, {
      headers: { Authorization: `Bearer ${loginBody.token}` },
    });
    assert.equal(opsRes.status, 200);
    const opsBody = await opsRes.json();
    assert.ok(Array.isArray(opsBody.types));
    assert.ok(opsBody.types.some((op) => op.type === 'service.action'));

    // Prometheus SD targets auth
    const promRes = await fetch(`${base}/api/v1/observability/prometheus/targets`, {
      headers: { Authorization: 'Bearer prom-secret-token' },
    });
    assert.equal(promRes.status, 200);
    assert.deepEqual(await promRes.json(), []);

    // 404 JSON
    const notFoundRes = await fetch(`${base}/api/v1/does-not-exist`);
    assert.equal(notFoundRes.status, 404);
    assert.deepEqual(await notFoundRes.json(), { error: 'not found' });
  } finally {
    delete process.env.PROMETHEUS_SD_TOKEN;
    await new Promise((resolve) => server.close(resolve));
  }
});
