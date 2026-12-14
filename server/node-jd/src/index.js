import 'dotenv/config';
import http from 'node:http';
import { createApp } from './app.js';
import { loadMonitoringConfig, parseListenAddr, readVersion } from './config.js';
import { applyMigrations } from './db/migrate.js';
import { createPool } from './db/pool.js';
import { seedInitialAdmin } from './routes/auth.js';
import { attachTerminalWS } from './routes/terminal.js';
import { startBackgroundLoops } from './services/maintenance.js';
import { hashToken, RateLimiter, Sealer } from './utils/crypto.js';
import { TelemetryHub } from './utils/sse.js';

async function main() {
  const dsn = process.env.DATABASE_URL;
  if (!dsn) {
    console.error('DATABASE_URL is required');
    process.exit(1);
  }

  const command = process.argv[2];
  const pool = createPool(dsn);

  if (command === 'migrate') {
    try {
      const applied = await applyMigrations(pool);
      console.log(
        applied.length > 0 ? `applied migrations: ${applied.join(', ')}` : 'schema is up to date'
      );
      await pool.end();
      process.exit(0);
    } catch (err) {
      console.error('migration failed:', err);
      await pool.end().catch(() => {});
      process.exit(1);
    }
  }

  const pepper = process.env.AGENT_TOKEN_PEPPER || '';
  if (!pepper) {
    console.error('AGENT_TOKEN_PEPPER is required');
    await pool.end().catch(() => {});
    process.exit(1);
  }

  const cfg = loadMonitoringConfig(process.env);

  let adminToken = '';
  let adminTokenHash = '';
  if (process.env.ADMIN_API_TOKEN) {
    if (process.env.ADMIN_API_TOKEN.length < 32) {
      console.error('ADMIN_API_TOKEN must be at least 32 characters');
      await pool.end().catch(() => {});
      process.exit(1);
    }
    adminToken = process.env.ADMIN_API_TOKEN;
    adminTokenHash = hashToken(pepper, adminToken);
  } else {
    console.info(
      'INFO: ADMIN_API_TOKEN is not set; dashboard API routes require user email/password session authentication.'
    );
  }

  if (String(process.env.AUTO_MIGRATE || 'true').toLowerCase() !== 'false') {
    const applied = await applyMigrations(pool);
    if (applied.length > 0) {
      console.info('applied migrations:', applied.join(', '));
    }
  }

  await seedInitialAdmin(pool);

  await pool
    .query("UPDATE terminal_sessions SET ended_at = now(), end_reason = 'orphaned' WHERE ended_at IS NULL")
    .catch(() => {});
  await pool.query('DELETE FROM user_sessions WHERE expires_at <= now()').catch(() => {});

  const { sealer: sshSealer, error: sshSealerErr } = Sealer.fromEnv('SSH_CREDENTIAL_KEY');
  if (!sshSealer && sshSealerErr) {
    console.warn(`WARNING: SSH terminal disabled: ${sshSealerErr.message}`);
  }

  const hub = new TelemetryHub();
  if (String(process.env.SSE_CROSS_REPLICA || 'true').toLowerCase() !== 'false') {
    await hub.startReplicaListener(dsn);
  }

  const ctx = {
    pool,
    pepper,
    cfg,
    adminToken,
    adminTokenHash,
    ingestLimit: new RateLimiter(cfg.ingestRatePerSec, cfg.ingestBurst),
    authFailLimit: new RateLimiter(cfg.authFailuresPerMin / 60, cfg.authFailureBurst),
    hub,
    sshSealer,
    sshSealerErr,
    startedAt: new Date(),
  };

  const app = createApp(ctx);
  const server = http.createServer(app);
  server.requestTimeout = 0; // allow SSE & long-polling
  server.headersTimeout = 15000;
  attachTerminalWS(server, ctx);

  const loops = startBackgroundLoops(ctx);
  const { host, port } = parseListenAddr(process.env);

  server.listen(port, host, () => {
    console.info(`hostkit Node.js API ${readVersion()} listening on ${host}:${port}`);
  });

  const shutdown = async (signal) => {
    console.info(`received ${signal}, shutting down...`);
    loops.stop();
    await hub.stop();
    server.close(async () => {
      await pool.end().catch(() => {});
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('fatal startup error:', err);
  process.exit(1);
});
