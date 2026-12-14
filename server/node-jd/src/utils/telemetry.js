import { isUuid } from './crypto.js';

export const LIMITS = {
  MAX_DISKS: 64,
  MAX_INTERFACES: 256,
  MAX_ADDRESSES: 32,
  MAX_CORES: 4096,
  MAX_STRING: 255,
  MAX_PATH: 1024,
  MAX_FUTURE_SKEW_MS: 2 * 60 * 1000,
  MAX_SAMPLE_AGE_MS: 24 * 60 * 60 * 1000,
  MAX_BYTES_PER_SEC: 1e12,
  MAX_PACKETS_PER_SEC: 1e10,
};

function num(v, fallback = 0) {
  return typeof v === 'number' && Number.isFinite(v) ? v : fallback;
}

function pctCheck(errs, name, val) {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > 100) {
    errs.push(`${name} must be between 0 and 100`);
  }
}

function nonnegCheck(errs, name, val, max) {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > max) {
    errs.push(`${name} out of range`);
  }
}

function strCheck(errs, name, s, max) {
  if (typeof s !== 'string') return;
  if (Buffer.byteLength(s, 'utf8') > max) {
    errs.push(`${name} exceeds ${max} bytes`);
  }
  if (s.includes('\0')) {
    errs.push(`${name} contains NUL`);
  }
}

function usageCheck(errs, name, total, used, avail) {
  if (used > total) errs.push(`${name}: used exceeds total`);
  if (avail > total) errs.push(`${name}: available exceeds total`);
}

function normalizeInterface(raw) {
  const it = raw || {};
  return {
    name: String(it.name || ''),
    addresses: Array.isArray(it.addresses) ? it.addresses.map(String) : [],
    up: Boolean(it.up),
    virtual: Boolean(it.virtual),
    mtu: Number.isInteger(it.mtu) ? it.mtu : 0,
    rx_bytes: num(it.rx_bytes, num(it.RxBytes, 0)),
    rx_packets: num(it.rx_packets, num(it.RxPackets, 0)),
    rx_errors: num(it.rx_errors, num(it.RxErrors, 0)),
    tx_bytes: num(it.tx_bytes, num(it.TxBytes, 0)),
    tx_packets: num(it.tx_packets, num(it.TxPackets, 0)),
    tx_errors: num(it.tx_errors, num(it.TxErrors, 0)),
    rx_bytes_per_sec: num(it.rx_bytes_per_sec, 0),
    tx_bytes_per_sec: num(it.tx_bytes_per_sec, 0),
    rx_packets_per_sec: num(it.rx_packets_per_sec, 0),
    tx_packets_per_sec: num(it.tx_packets_per_sec, 0),
  };
}

export function normalizeHeartbeat(body, now = new Date()) {
  const errs = [];
  if (!body || typeof body !== 'object') {
    throw new ValidationError(['invalid payload']);
  }

  const schemaVersion = body.schema_version ?? 0;
  if (schemaVersion !== 0 && schemaVersion !== 1 && schemaVersion !== 2) {
    errs.push('unsupported schema_version');
  }
  if (!isUuid(body.server_id)) {
    errs.push('invalid server_id');
  }
  strCheck(errs, 'hostname', body.hostname || '', LIMITS.MAX_STRING);
  strCheck(errs, 'os', body.os || '', LIMITS.MAX_STRING);
  strCheck(errs, 'agent_version', body.agent_version || '', 64);

  let snap;
  if (body.metrics && typeof body.metrics === 'object') {
    const m = body.metrics;
    const collectedAt = m.collected_at ? new Date(m.collected_at) : now;
    if (Number.isNaN(collectedAt.getTime())) {
      errs.push('invalid metrics.collected_at');
    } else {
      if (collectedAt.getTime() - now.getTime() > LIMITS.MAX_FUTURE_SKEW_MS) {
        errs.push('metrics.collected_at is too far in the future');
      }
      if (now.getTime() - collectedAt.getTime() > LIMITS.MAX_SAMPLE_AGE_MS) {
        errs.push('metrics.collected_at is older than 24h');
      }
    }

    const cpu = m.cpu || {};
    const mem = m.memory || {};
    const swap = m.swap || {};
    const disks = Array.isArray(m.disks) ? m.disks : [];
    const net = m.network || {};
    const sys = m.system || {};

    snap = {
      collected_at: Number.isNaN(collectedAt.getTime()) ? now : collectedAt,
      cpu: {
        usage_percent: num(cpu.usage_percent, 0),
        user_percent: typeof cpu.user_percent === 'number' ? cpu.user_percent : undefined,
        system_percent: typeof cpu.system_percent === 'number' ? cpu.system_percent : undefined,
        iowait_percent: typeof cpu.iowait_percent === 'number' ? cpu.iowait_percent : undefined,
        steal_percent: typeof cpu.steal_percent === 'number' ? cpu.steal_percent : undefined,
        idle_percent: typeof cpu.idle_percent === 'number' ? cpu.idle_percent : undefined,
        per_core_percent: Array.isArray(cpu.per_core_percent) ? cpu.per_core_percent : undefined,
        cores: Number.isInteger(cpu.cores) ? cpu.cores : 0,
        sample_seconds: num(cpu.sample_seconds, 0),
      },
      memory: {
        total_bytes: num(mem.total_bytes, 0),
        used_bytes: num(mem.used_bytes, 0),
        available_bytes: num(mem.available_bytes, 0),
        free_bytes: num(mem.free_bytes, 0),
        cached_bytes: num(mem.cached_bytes, 0),
        buffers_bytes: num(mem.buffers_bytes, 0),
        used_percent: num(mem.used_percent, 0),
      },
      swap: {
        total_bytes: num(swap.total_bytes, 0),
        used_bytes: num(swap.used_bytes, 0),
        available_bytes: num(swap.available_bytes, 0),
        used_percent: num(swap.used_percent, 0),
      },
      disks: disks.map((d) => ({
        device: String(d?.device || ''),
        mount_point: String(d?.mount_point || ''),
        fs_type: String(d?.fs_type || ''),
        total_bytes: num(d?.total_bytes, 0),
        used_bytes: num(d?.used_bytes, 0),
        available_bytes: num(d?.available_bytes, 0),
        used_percent: num(d?.used_percent, 0),
      })),
      network: {
        interfaces: Array.isArray(net.interfaces) ? net.interfaces.map(normalizeInterface) : [],
        rx_bytes_per_sec: num(net.rx_bytes_per_sec, 0),
        tx_bytes_per_sec: num(net.tx_bytes_per_sec, 0),
        rx_packets_per_sec: num(net.rx_packets_per_sec, 0),
        tx_packets_per_sec: num(net.tx_packets_per_sec, 0),
        totals_scope: String(net.totals_scope || ''),
        interval_seconds: num(net.interval_seconds, 0),
        rate_valid: Boolean(net.rate_valid),
      },
      system: {
        hostname: String(sys.hostname || body.hostname || ''),
        os: String(sys.os || body.os || ''),
        kernel: String(sys.kernel || ''),
        arch: String(sys.arch || ''),
        cpu_model: String(sys.cpu_model || ''),
        logical_cores: Number.isInteger(sys.logical_cores) ? sys.logical_cores : 0,
        load1: num(sys.load1, 0),
        load5: num(sys.load5, 0),
        load15: num(sys.load15, 0),
        uptime_seconds: num(sys.uptime_seconds, 0),
        boot_time: Number.isInteger(sys.boot_time) ? sys.boot_time : 0,
      },
      errors: Array.isArray(m.errors) ? m.errors.slice(0, 32).map((e) => String(e).slice(0, 512)) : undefined,
    };
  } else {
    // Legacy flat agent format
    const memTotal = num(body.memory_total_bytes, 0);
    const memUsed = num(body.memory_used_bytes, 0);
    const diskTotal = num(body.disk_total_bytes, 0);
    const diskUsed = num(body.disk_used_bytes, 0);
    const memPct = memTotal > 0 ? (memUsed / memTotal) * 100 : 0;
    const diskPct = diskTotal > 0 ? (diskUsed / diskTotal) * 100 : 0;

    snap = {
      collected_at: now,
      cpu: { usage_percent: num(body.cpu_percent, 0), cores: 0, sample_seconds: 0 },
      memory: {
        total_bytes: memTotal,
        used_bytes: memUsed,
        available_bytes: Math.max(0, memTotal - memUsed),
        free_bytes: 0,
        cached_bytes: 0,
        buffers_bytes: 0,
        used_percent: memPct,
      },
      swap: { total_bytes: 0, used_bytes: 0, available_bytes: 0, used_percent: 0 },
      disks:
        diskTotal > 0 || diskUsed > 0
          ? [
              {
                device: '',
                mount_point: '/',
                fs_type: '',
                total_bytes: diskTotal,
                used_bytes: diskUsed,
                available_bytes: Math.max(0, diskTotal - diskUsed),
                used_percent: diskPct,
              },
            ]
          : [],
      network: {
        interfaces: [],
        rx_bytes_per_sec: 0,
        tx_bytes_per_sec: 0,
        rx_packets_per_sec: 0,
        tx_packets_per_sec: 0,
        totals_scope: '',
        interval_seconds: 0,
        rate_valid: false,
      },
      system: {
        hostname: String(body.hostname || ''),
        os: String(body.os || ''),
        kernel: '',
        arch: '',
        cpu_model: '',
        logical_cores: 0,
        load1: num(body.load1, 0),
        load5: 0,
        load15: 0,
        uptime_seconds: 0,
        boot_time: 0,
      },
    };
  }

  validateSnapshot(errs, snap);
  if (errs.length > 0) {
    throw new ValidationError(errs);
  }
  return snap;
}

function validateSnapshot(errs, s) {
  pctCheck(errs, 'cpu.usage_percent', s.cpu.usage_percent);
  for (const k of ['user_percent', 'system_percent', 'iowait_percent', 'steal_percent', 'idle_percent']) {
    if (s.cpu[k] !== undefined) pctCheck(errs, `cpu.${k}`, s.cpu[k]);
  }
  nonnegCheck(errs, 'cpu.sample_seconds', s.cpu.sample_seconds, 3600);
  if (s.cpu.cores < 0 || s.cpu.cores > LIMITS.MAX_CORES) errs.push('cpu.cores out of range');
  if (s.cpu.per_core_percent) {
    if (
      s.cpu.per_core_percent.length > LIMITS.MAX_CORES ||
      (s.cpu.cores > 0 && s.cpu.per_core_percent.length > s.cpu.cores)
    ) {
      errs.push('cpu.per_core_percent has more entries than cores');
    }
    for (let i = 0; i < s.cpu.per_core_percent.length; i += 1) {
      const p = s.cpu.per_core_percent[i];
      if (typeof p !== 'number' || !Number.isFinite(p) || p < 0 || p > 100) {
        errs.push(`cpu.per_core_percent[${i}] must be between 0 and 100`);
        break;
      }
    }
  }

  usageCheck(errs, 'memory', s.memory.total_bytes, s.memory.used_bytes, s.memory.available_bytes);
  if (s.memory.free_bytes > s.memory.total_bytes) errs.push('memory: free exceeds total');
  pctCheck(errs, 'memory.used_percent', s.memory.used_percent);

  usageCheck(errs, 'swap', s.swap.total_bytes, s.swap.used_bytes, s.swap.available_bytes);
  pctCheck(errs, 'swap.used_percent', s.swap.used_percent);

  if (s.disks.length > LIMITS.MAX_DISKS) {
    errs.push(`too many disks (max ${LIMITS.MAX_DISKS})`);
  } else {
    const seen = new Set();
    s.disks.forEach((d, i) => {
      const n = `disks[${i}]`;
      if (!d.mount_point || !d.mount_point.startsWith('/')) errs.push(`${n}.mount_point must be an absolute path`);
      if (seen.has(d.mount_point)) errs.push(`${n}.mount_point duplicated`);
      seen.add(d.mount_point);
      strCheck(errs, `${n}.mount_point`, d.mount_point, LIMITS.MAX_PATH);
      strCheck(errs, `${n}.device`, d.device, LIMITS.MAX_PATH);
      strCheck(errs, `${n}.fs_type`, d.fs_type, 64);
      usageCheck(errs, n, d.total_bytes, d.used_bytes, d.available_bytes);
      pctCheck(errs, `${n}.used_percent`, d.used_percent);
    });
  }

  if (s.network.interfaces.length > LIMITS.MAX_INTERFACES) {
    errs.push(`too many network interfaces (max ${LIMITS.MAX_INTERFACES})`);
  } else {
    const seen = new Set();
    s.network.interfaces.forEach((it, i) => {
      const n = `network.interfaces[${i}]`;
      if (!it.name || seen.has(it.name)) errs.push(`${n}.name missing or duplicated`);
      seen.add(it.name);
      strCheck(errs, `${n}.name`, it.name, 64);
      if (it.addresses.length > LIMITS.MAX_ADDRESSES) errs.push(`${n}: too many addresses`);
      it.addresses.forEach((a) => strCheck(errs, `${n}.addresses`, a, 64));
      nonnegCheck(errs, `${n}.rx_bytes_per_sec`, it.rx_bytes_per_sec, LIMITS.MAX_BYTES_PER_SEC);
      nonnegCheck(errs, `${n}.tx_bytes_per_sec`, it.tx_bytes_per_sec, LIMITS.MAX_BYTES_PER_SEC);
      nonnegCheck(errs, `${n}.rx_packets_per_sec`, it.rx_packets_per_sec, LIMITS.MAX_PACKETS_PER_SEC);
      nonnegCheck(errs, `${n}.tx_packets_per_sec`, it.tx_packets_per_sec, LIMITS.MAX_PACKETS_PER_SEC);
      if (it.mtu < 0 || it.mtu > 1 << 20) errs.push(`${n}.mtu out of range`);
    });
  }

  nonnegCheck(errs, 'network.rx_bytes_per_sec', s.network.rx_bytes_per_sec, LIMITS.MAX_BYTES_PER_SEC);
  nonnegCheck(errs, 'network.tx_bytes_per_sec', s.network.tx_bytes_per_sec, LIMITS.MAX_BYTES_PER_SEC);
  nonnegCheck(errs, 'network.rx_packets_per_sec', s.network.rx_packets_per_sec, LIMITS.MAX_PACKETS_PER_SEC);
  nonnegCheck(errs, 'network.tx_packets_per_sec', s.network.tx_packets_per_sec, LIMITS.MAX_PACKETS_PER_SEC);
  nonnegCheck(errs, 'network.interval_seconds', s.network.interval_seconds, 86400);
  if (!['', 'physical', 'all_non_loopback'].includes(s.network.totals_scope)) {
    errs.push('network.totals_scope must be physical or all_non_loopback');
  }

  strCheck(errs, 'system.hostname', s.system.hostname, LIMITS.MAX_STRING);
  strCheck(errs, 'system.os', s.system.os, LIMITS.MAX_STRING);
  strCheck(errs, 'system.kernel', s.system.kernel, LIMITS.MAX_STRING);
  strCheck(errs, 'system.arch', s.system.arch, 32);
  strCheck(errs, 'system.cpu_model', s.system.cpu_model, LIMITS.MAX_STRING);
  if (s.system.logical_cores < 0 || s.system.logical_cores > LIMITS.MAX_CORES) {
    errs.push('system.logical_cores out of range');
  }
  nonnegCheck(errs, 'system.load1', s.system.load1, 1e6);
  nonnegCheck(errs, 'system.load5', s.system.load5, 1e6);
  nonnegCheck(errs, 'system.load15', s.system.load15, 1e6);
  if (s.system.boot_time < 0) errs.push('system.boot_time must not be negative');
}

export class ValidationError extends Error {
  constructor(errors) {
    super(errors.join('; '));
    this.name = 'ValidationError';
    this.errors = errors;
  }
}
