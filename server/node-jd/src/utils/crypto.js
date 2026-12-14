import crypto from 'node:crypto';
import net from 'node:net';

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(v) {
  return typeof v === 'string' && UUID_RE.test(v.trim());
}

export function newUuid() {
  return crypto.randomUUID();
}

export function randomHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function hashToken(pepper, token) {
  return crypto
    .createHash('sha256')
    .update(String(pepper || '') + String(token || ''), 'utf8')
    .digest('hex');
}

export function constantEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function decodeKey32(raw) {
  if (!raw || typeof raw !== 'string') {
    throw new Error('encryption key is not set');
  }
  const s = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    return Buffer.from(s, 'hex');
  }
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const buf = Buffer.from(b64, 'base64');
  if (buf.length !== 32) {
    throw new Error('encryption key must decode to 32 bytes (64 hex chars or base64)');
  }
  return buf;
}

export class Sealer {
  constructor(key32) {
    if (!Buffer.isBuffer(key32) || key32.length !== 32) {
      throw new Error('Sealer requires a 32-byte key');
    }
    this.key = key32;
  }

  static fromEnv(envKey) {
    const raw = process.env[envKey];
    if (!raw) return { sealer: null, error: new Error(`${envKey} is not set`) };
    try {
      return { sealer: new Sealer(decodeKey32(raw)), error: null };
    } catch (err) {
      return { sealer: null, error: err };
    }
  }

  seal(plaintext, aad = '') {
    const data = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, nonce);
    if (aad) cipher.setAAD(Buffer.from(String(aad), 'utf8'));
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([nonce, encrypted, tag]);
  }

  open(sealed, aad = '') {
    const buf = Buffer.isBuffer(sealed) ? sealed : Buffer.from(sealed);
    if (buf.length < 12 + 16) {
      throw new Error('sealed value too short');
    }
    const nonce = buf.subarray(0, 12);
    const tag = buf.subarray(buf.length - 16);
    const ciphertext = buf.subarray(12, buf.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, nonce);
    if (aad) decipher.setAAD(Buffer.from(String(aad), 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }
}

export class RateLimiter {
  constructor(ratePerSec, burst) {
    this.rate = Math.max(0, Number(ratePerSec) || 0);
    this.burst = Math.max(1, Number(burst) || 1);
    this.buckets = new Map();
  }

  allow(key, nowMs = Date.now()) {
    if (this.rate <= 0) return { allowed: true, waitMs: 0 };
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.burst, lastMs: nowMs };
      this.buckets.set(key, b);
    } else {
      const elapsedSec = Math.max(0, (nowMs - b.lastMs) / 1000);
      b.tokens = Math.min(this.burst, b.tokens + elapsedSec * this.rate);
      b.lastMs = nowMs;
    }

    if (b.tokens >= 1) {
      b.tokens -= 1;
      return { allowed: true, waitMs: 0 };
    }

    const waitMs = Math.ceil(((1 - b.tokens) / this.rate) * 1000);
    return { allowed: false, waitMs };
  }

  refund(key) {
    const b = this.buckets.get(key);
    if (!b) return;
    b.tokens = Math.min(this.burst, b.tokens + 1);
  }
}

export function clientKey(req) {
  const ip = req.ip || req.socket?.remoteAddress || '';
  return ip.replace(/^::ffff:/, '');
}

export const ServerStatus = Object.freeze({
  PENDING: 'pending',
  ONLINE: 'online',
  STALE: 'stale',
  OFFLINE: 'offline',
  DISCONNECTED: 'disconnected',
});

export function computeStatus(lastSeen, nowMs, cfg) {
  if (!lastSeen) return ServerStatus.PENDING;
  const seenMs = lastSeen instanceof Date ? lastSeen.getTime() : Date.parse(lastSeen);
  if (!Number.isFinite(seenMs)) return ServerStatus.PENDING;
  const ageMs = nowMs - seenMs;
  if (ageMs <= cfg.onlineWindowMs) return ServerStatus.ONLINE;
  if (ageMs <= cfg.offlineAfterMs) return ServerStatus.STALE;
  return ServerStatus.OFFLINE;
}

export function resolveStatus(lastSeen, credentialRevoked, nowMs, cfg) {
  if (credentialRevoked) return ServerStatus.DISCONNECTED;
  return computeStatus(lastSeen, nowMs, cfg);
}

export function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  if (/[\s\t\r\n]/.test(email)) return false;
  const at = email.indexOf('@');
  return at > 0 && at < email.length - 3 && email.slice(at + 1).includes('.');
}

function parseAddr(raw) {
  if (typeof raw !== 'string') return null;
  let s = raw.trim();
  const slash = s.indexOf('/');
  if (slash >= 0) s = s.slice(0, slash);
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (s.toLowerCase().startsWith('::ffff:')) {
    const maybeV4 = s.slice(7);
    if (net.isIPv4(maybeV4)) s = maybeV4;
  }
  const kind = net.isIP(s);
  if (!kind) return null;
  return { ip: s, version: kind };
}

export function classifyIP(raw) {
  const parsed = parseAddr(raw);
  if (!parsed) return 'invalid';
  const { ip, version } = parsed;

  if (version === 4) {
    const parts = ip.split('.').map((x) => Number.parseInt(x, 10));
    const [a, b, c, d] = parts;
    if (a === 0 && b === 0 && c === 0 && d === 0) return 'invalid';
    if (a >= 224 && a <= 239) return 'invalid'; // multicast
    if (a === 127) return 'loopback';
    if (a === 169 && b === 254) return 'link_local';
    if (a === 10) return 'private';
    if (a === 172 && b >= 16 && b <= 31) return 'private';
    if (a === 192 && b === 168) return 'private';
    if (a === 100 && b >= 64 && b <= 127) return 'private'; // CGNAT RFC 6598
    return 'public';
  }

  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '0:0:0:0:0:0:0:0') return 'invalid';
  if (lower.startsWith('ff')) return 'invalid';
  if (lower === '::1') return 'loopback';
  if (lower.startsWith('fe80:') || /^fe[89ab]/.test(lower)) return 'link_local';
  if (lower.startsWith('fc') || lower.startsWith('fd')) return 'private';
  return 'public';
}

export function summarizeIPs(addrs) {
  const publicIPs = [];
  const privateIPs = [];
  const seen = new Set();

  for (const raw of addrs || []) {
    const parsed = parseAddr(raw);
    if (!parsed) continue;
    if (seen.has(parsed.ip)) continue;
    seen.add(parsed.ip);
    const scope = classifyIP(parsed.ip);
    if (scope === 'public') publicIPs.push(parsed.ip);
    else if (scope === 'private') privateIPs.push(parsed.ip);
  }

  const sortV4First = (a, b) => {
    const a4 = net.isIPv4(a);
    const b4 = net.isIPv4(b);
    if (a4 !== b4) return a4 ? -1 : 1;
    return 0;
  };
  publicIPs.sort(sortV4First);
  privateIPs.sort(sortV4First);

  const out = {
    public_ips: publicIPs,
    private_ips: privateIPs,
  };
  if (publicIPs.length > 0) out.primary_public_ip = publicIPs[0];
  if (privateIPs.length > 0) out.primary_private_ip = privateIPs[0];
  return out;
}

export function normalizeArch(arch) {
  const a = String(arch || '').trim().toLowerCase();
  if (a === 'x86_64' || a === 'amd64') return 'amd64';
  if (a === 'aarch64' || a === 'arm64') return 'arm64';
  return '';
}

export function parseSemver(s) {
  let v = String(s || '').trim().replace(/^agent-/, '').replace(/^v/, '');
  const plus = v.indexOf('+');
  if (plus >= 0) v = v.slice(0, plus);
  let pre = '';
  const dash = v.indexOf('-');
  if (dash >= 0) {
    pre = v.slice(dash + 1);
    v = v.slice(0, dash);
  }
  const parts = v.split('.');
  if (parts.length !== 3) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number.parseInt(p, 10) : -1));
  if (nums.some((n) => n < 0)) return null;
  return { core: nums, pre };
}

export function compareVersions(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa && !pb) return 0;
  if (!pa) return -1;
  if (!pb) return 1;
  for (let i = 0; i < 3; i += 1) {
    if (pa.core[i] !== pb.core[i]) return pa.core[i] < pb.core[i] ? -1 : 1;
  }
  if (pa.pre === pb.pre) return 0;
  if (pa.pre === '') return 1;
  if (pb.pre === '') return -1;
  return pa.pre < pb.pre ? -1 : 1;
}
