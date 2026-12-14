import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VERSION_PATH = path.resolve(__dirname, '..', 'VERSION');

let cachedVersion = null;

export function readVersion() {
  if (cachedVersion) return cachedVersion;
  try {
    cachedVersion = fs.readFileSync(VERSION_PATH, 'utf8').trim() || '0.5.3';
  } catch {
    cachedVersion = '0.5.3';
  }
  return cachedVersion;
}

export function getVersionInfo() {
  const info = {
    version: readVersion(),
    node_version: process.version,
  };
  if (process.env.HOSTKIT_COMMIT) info.commit = process.env.HOSTKIT_COMMIT;
  if (process.env.HOSTKIT_BUILD_TIME) info.build_time = process.env.HOSTKIT_BUILD_TIME;
  return info;
}

export function parseDurationMs(value) {
  if (typeof value !== 'string') return NaN;
  const v = value.trim();
  if (!v) return NaN;
  const match = v.match(/^(\d+(?:\.\d+)?)(ms|s|m|h|d)$/i);
  if (!match) return NaN;
  const n = Number(match[1]);
  if (!Number.isFinite(n) || n < 0) return NaN;
  const unit = match[2].toLowerCase();
  const multipliers = {
    ms: 1,
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
  };
  return Math.round(n * multipliers[unit]);
}

export function defaultMonitoringConfig() {
  return {
    onlineWindowMs: 90 * 1000,
    offlineAfterMs: 5 * 60 * 1000,
    rawRetentionMs: 7 * 24 * 60 * 60 * 1000,
    rollupRetentionMs: 90 * 24 * 60 * 60 * 1000,
    maintenanceIntervalMs: 60 * 1000,
    ingestRatePerSec: 1,
    ingestBurst: 60,
    authFailuresPerMin: 10,
    authFailureBurst: 20,
  };
}

export function loadMonitoringConfig(env = process.env) {
  const cfg = defaultMonitoringConfig();
  const durationFields = [
    ['STATUS_ONLINE_WINDOW', 'onlineWindowMs'],
    ['STATUS_OFFLINE_AFTER', 'offlineAfterMs'],
    ['METRICS_RAW_RETENTION', 'rawRetentionMs'],
    ['METRICS_ROLLUP_RETENTION', 'rollupRetentionMs'],
    ['MAINTENANCE_INTERVAL', 'maintenanceIntervalMs'],
  ];
  for (const [envKey, prop] of durationFields) {
    const raw = env[envKey];
    if (!raw) continue;
    const ms = parseDurationMs(raw);
    if (!Number.isFinite(ms) || ms <= 0) {
      throw new Error(`${envKey}: invalid duration "${raw}"`);
    }
    cfg[prop] = ms;
  }

  for (const [envKey, prop] of [
    ['INGEST_RATE_PER_SEC', 'ingestRatePerSec'],
    ['AUTH_FAILURES_PER_MIN', 'authFailuresPerMin'],
  ]) {
    const raw = env[envKey];
    if (raw === undefined || raw === '') continue;
    const x = Number(raw);
    if (!Number.isFinite(x) || x < 0) {
      throw new Error(`${envKey}: invalid number "${raw}"`);
    }
    cfg[prop] = x;
  }

  for (const [envKey, prop] of [
    ['INGEST_BURST', 'ingestBurst'],
    ['AUTH_FAILURE_BURST', 'authFailureBurst'],
  ]) {
    const raw = env[envKey];
    if (raw === undefined || raw === '') continue;
    const n = Number.parseInt(raw, 10);
    if (!Number.isInteger(n) || n < 1) {
      throw new Error(`${envKey}: invalid count "${raw}"`);
    }
    cfg[prop] = n;
  }

  if (cfg.offlineAfterMs <= cfg.onlineWindowMs) {
    throw new Error('STATUS_OFFLINE_AFTER must be greater than STATUS_ONLINE_WINDOW');
  }
  if (cfg.rawRetentionMs < 24 * 60 * 60 * 1000) {
    throw new Error('METRICS_RAW_RETENTION must be at least 24h');
  }
  if (cfg.rollupRetentionMs < cfg.rawRetentionMs) {
    throw new Error('METRICS_ROLLUP_RETENTION must be >= METRICS_RAW_RETENTION');
  }

  return cfg;
}

export function parseListenAddr(env = process.env) {
  if (env.PORT) {
    const port = Number.parseInt(env.PORT, 10);
    if (Number.isInteger(port) && port > 0) return { host: '0.0.0.0', port };
  }
  const addr = (env.HTTP_ADDR || ':8080').trim();
  const idx = addr.lastIndexOf(':');
  if (idx === -1) {
    return { host: '0.0.0.0', port: Number.parseInt(addr, 10) || 8080 };
  }
  const host = addr.slice(0, idx) || '0.0.0.0';
  const port = Number.parseInt(addr.slice(idx + 1), 10) || 8080;
  return { host, port };
}

export function isAllowedOrigin(origin, rawCorsOrigins = process.env.CORS_ORIGINS || '') {
  if (!origin || typeof origin !== 'string') return false;
  const cleanOrigin = origin.trim().replace(/\/+$/, '');
  if (!cleanOrigin || origin !== cleanOrigin) return false;
  if (cleanOrigin === 'https://your-domain.com' || cleanOrigin === 'https://hostkit.your-domain.com') {
    return true;
  }
  const trimmed = String(rawCorsOrigins || '').trim();
  if (!trimmed) {
    return (
      cleanOrigin.startsWith('http://localhost:') ||
      cleanOrigin.startsWith('http://127.0.0.1:') ||
      cleanOrigin.startsWith('http://[::1]:')
    );
  }
  for (const part of trimmed.split(',')) {
    const c = part.trim().replace(/^["']|["']$/g, '').replace(/\/+$/, '');
    if (!c || c === '*') continue;
    if (cleanOrigin === c) return true;
  }
  return false;
}
