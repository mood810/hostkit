import 'dotenv/config';
import { loadMonitoringConfig, readVersion } from './config.js';
import { applyMigrations } from './db/migrate.js';
import { createPool } from './db/pool.js';
import {
  backupAndRestoreTick,
  evaluateAlertsTick,
  expireOperations,
  maintenanceEngineTick,
  runTelemetryMaintenance,
  trackRebootsTick,
} from './services/maintenance.js';

async function main() {
  const dsn = process.env.DATABASE_URL;
  if (!dsn) {
    console.error('DATABASE_URL is required');
    process.exit(1);
  }

  const cfg = loadMonitoringConfig(process.env);
  const pool = createPool(dsn);

  if (String(process.env.AUTO_MIGRATE || 'false').toLowerCase() === 'true') {
    await applyMigrations(pool);
  }

  console.info(
    `hostkit worker ${readVersion()} started (interval ${cfg.maintenanceIntervalMs}ms)`
  );

  let stopping = false;
  const evalState = { breachSince: new Map() };

  const runMaintenanceCycle = async () => {
    try {
      const res = await runTelemetryMaintenance(pool, cfg);
      const expired = await expireOperations(pool);
      if (res.skipped) {
        console.info('maintenance skipped: another instance holds the lock');
      } else {
        console.info(
          `maintenance: rollup_buckets=${res.rollup_buckets} status_updated=${res.status_updated} expired_ops=${expired}`
        );
      }
    } catch (err) {
      console.error('maintenance failed:', err?.message || err);
    }
  };

  await runMaintenanceCycle();

  const maintTimer = setInterval(runMaintenanceCycle, cfg.maintenanceIntervalMs);
  const fastTimer = setInterval(async () => {
    if (stopping) return;
    await trackRebootsTick(pool).catch((err) => console.error('reboots:', err.message));
    await maintenanceEngineTick(pool).catch((err) => console.error('maint-engine:', err.message));
  }, 15000);

  const backupTimer =
    String(process.env.RUN_BACKUP_ENGINE || 'false').toLowerCase() === 'true'
      ? setInterval(async () => {
          if (stopping) return;
          await backupAndRestoreTick(pool).catch((err) => console.error('backup-engine:', err.message));
        }, 20000)
      : null;

  const alertTimer =
    String(process.env.RUN_ALERT_ENGINE || 'false').toLowerCase() === 'true'
      ? setInterval(async () => {
          if (stopping) return;
          await evaluateAlertsTick(pool, cfg, evalState).catch((err) =>
            console.error('alert-engine:', err.message)
          );
        }, 30000)
      : null;

  const stop = async (sig) => {
    if (stopping) return;
    stopping = true;
    console.info(`worker received ${sig}, stopping...`);
    clearInterval(maintTimer);
    clearInterval(fastTimer);
    if (backupTimer) clearInterval(backupTimer);
    if (alertTimer) clearInterval(alertTimer);
    await pool.end().catch(() => {});
    process.exit(0);
  };

  process.on('SIGINT', () => stop('SIGINT'));
  process.on('SIGTERM', () => stop('SIGTERM'));
}

main().catch((err) => {
  console.error('worker fatal:', err);
  process.exit(1);
});
