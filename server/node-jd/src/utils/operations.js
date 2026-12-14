import net from 'node:net';
import path from 'node:path';
import { isUuid } from './crypto.js';

export const PROTOCOL_VERSION = 1;
export const MIN_PROTOCOL_VERSION = 1;

export const LIMITS = {
  MAX_MESSAGE: 2 * 1024,
  MAX_ERROR: 4 * 1024,
  MAX_OUTPUT_SUMMARY: 64 * 1024,
  MAX_RESULT: 128 * 1024,
  MAX_PARAMS: 96 * 1024,
  MAX_REPORT_BODY: 256 * 1024,
  MAX_POLL_BODY: 64 * 1024,
  MAX_FILE_READ: 64 * 1024,
  MAX_FILE_WRITE: 64 * 1024,
  MAX_LIST_OFFSET: 1_000_000,
  MAX_PATH_LEN: 4096,
  MAX_UPLOAD_SIZE: 256 * 1024 * 1024,
  MAX_ARCHIVE_ITEMS: 200,
};

export const SCRUBBED_CONTENT_KEY = '_content_scrubbed';

export const STATUSES = ['queued', 'pending', 'running', 'succeeded', 'failed', 'cancelled', 'timed_out'];
export const ACTIVE_STATUSES = ['queued', 'pending', 'running'];
export const TERMINAL_STATUSES = ['succeeded', 'failed', 'cancelled', 'timed_out'];
export const AGENT_REPORTABLE_STATUSES = ['running', 'succeeded', 'failed', 'cancelled', 'timed_out'];

export function isTerminalStatus(s) {
  return TERMINAL_STATUSES.includes(s);
}

export function isActiveStatus(s) {
  return ACTIVE_STATUSES.includes(s);
}

export function canTransition(from, to) {
  if (from === 'queued') return ['pending', 'cancelled', 'timed_out', 'failed'].includes(to);
  if (from === 'pending') return to === 'running' || isTerminalStatus(to);
  if (from === 'running') return to === 'running' || isTerminalStatus(to);
  return false;
}

export function roleMayRun(role, def) {
  if (['super_admin', 'admin', 'operator'].includes(role)) return true;
  return Boolean(def?.read_only);
}

export function isBackupOperation(type) {
  return String(type || '').startsWith('backup.');
}

export function isRestoreOperation(type) {
  return String(type || '').startsWith('restore.');
}

// ---------- Common regexes & validators ----------

const unitPattern = /^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,199}$/;
const unitSuffixes = ['.service', '.socket', '.timer', '.target', '.mount', '.path'];
const containerPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const imagePattern = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$/;
const hostPattern = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$/;
const pkgPattern = /^[a-z0-9][a-z0-9.+_-]{0,127}$/;
const userPattern = /^[a-z_][a-z0-9_-]{0,31}$/;
const portSpecPattern = /^\d{1,5}([: -]\d{1,5})?$/;
const ruleIdPattern = /^[A-Za-z0-9._:-]{1,64}$/;
const octalModePattern = /^0?[0-7]{3,4}$/;
const sha256Re = /^[0-9a-f]{64}$/i;
const releaseTagRe = /^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const bkPath = /^\/[A-Za-z0-9._@:+=,/ -]{0,1000}$/;
const bkGlob = /^[A-Za-z0-9._@:+=,/*?\[\] -]{1,1000}$/;
const bkName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const bkSnap = /^[a-f0-9]{8,64}$/;
const snapVolume = /^[A-Za-z0-9/][A-Za-z0-9_./:-]{0,254}$/;

export const AGENT_RELEASE_ASSETS = {
  amd64: 'hostkit-agent-linux-amd64',
  arm64: 'hostkit-agent-linux-arm64',
};

const PROTECTED_PACKAGES = new Set([
  'systemd', 'systemd-sysv', 'libc6', 'libc-bin', 'openssh-server', 'openssh-client',
  'sudo', 'apt', 'dpkg', 'dnf', 'yum', 'rpm', 'apk-tools', 'bash', 'coreutils',
  'initramfs-tools', 'grub-common', 'grub2-common', 'hostkit-agent',
]);

function isProtectedPackage(name) {
  if (PROTECTED_PACKAGES.has(name)) return true;
  return name.startsWith('linux-image') || name.startsWith('linux-headers') || name.startsWith('kernel');
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function cleanAbsPath(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.includes('\0') || p.length > LIMITS.MAX_PATH_LEN) {
    throw new Error('path must be an absolute path');
  }
  const parts = p.split('/');
  if (parts.includes('..')) {
    throw new Error('path cannot contain ..');
  }
  const cleaned = path.posix.normalize(p);
  if (!cleaned.startsWith('/')) throw new Error('path must be absolute');
  return cleaned;
}

function noParams(params) {
  if (params === undefined || params === null) return {};
  if (!isPlainObject(params) || Object.keys(params).length > 0) {
    throw new Error('this operation does not accept parameters');
  }
  return {};
}

function validateProcessSignal(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const pid = Number(p.pid);
  const sig = String(p.signal || '').toUpperCase();
  if (!Number.isInteger(pid) || pid <= 1) throw new Error('pid must be > 1');
  if (!['TERM', 'KILL', 'HUP', 'INT'].includes(sig)) throw new Error('signal must be TERM, KILL, HUP or INT');
  return { pid, signal: sig };
}

function cleanUnit(u) {
  const unit = String(u || '').trim();
  if (!unitPattern.test(unit) || !unitSuffixes.some((sfx) => unit.endsWith(sfx))) {
    throw new Error('unit must be a valid systemd unit name ending with .service/.socket/.timer/.target/.mount/.path');
  }
  return unit;
}

function validateServiceUnit(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { unit: cleanUnit(p.unit) };
}

function validateServiceAction(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const unit = cleanUnit(p.unit);
  const action = String(p.action || '').toLowerCase();
  if (!['start', 'stop', 'restart', 'reload', 'enable', 'disable'].includes(action)) {
    throw new Error('invalid service action');
  }
  return { unit, action };
}

function validateServiceLogs(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const unit = cleanUnit(p.unit);
  const lines = p.lines === undefined ? 200 : Number(p.lines);
  if (!Number.isInteger(lines) || lines < 1 || lines > 2000) throw new Error('lines must be 1..2000');
  return { unit, lines };
}

function validateDockerList(p) {
  if (!p || (isPlainObject(p) && Object.keys(p).length === 0)) return { all: false };
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { all: Boolean(p.all) };
}

function cleanContainerId(id) {
  const s = String(id || '').trim();
  if (!containerPattern.test(s)) throw new Error('invalid container id or name');
  return s;
}

function validateDockerId(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { id: cleanContainerId(p.id) };
}

function validateDockerLogs(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const id = cleanContainerId(p.id);
  const lines = p.lines === undefined ? 200 : Number(p.lines);
  if (!Number.isInteger(lines) || lines < 1 || lines > 2000) throw new Error('lines must be 1..2000');
  return { id, lines };
}

function validateDockerAction(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const id = cleanContainerId(p.id);
  const action = String(p.action || '').toLowerCase();
  if (!['start', 'stop', 'restart', 'pause', 'unpause'].includes(action)) {
    throw new Error('invalid container action');
  }
  return { id, action };
}

function validateDockerImagePull(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const image = String(p.image || '').trim();
  if (!imagePattern.test(image) || image.includes('..')) throw new Error('invalid docker image reference');
  return { image };
}

function validateDockerImageRemove(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const id = String(p.id || '').trim();
  if (!imagePattern.test(id)) throw new Error('invalid image id or reference');
  return { id, force: Boolean(p.force) };
}

function validateDockerEvents(p) {
  if (!p || Object.keys(p).length === 0) return { since_minutes: 60 };
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const m = p.since_minutes === undefined ? 60 : Number(p.since_minutes);
  if (!Number.isInteger(m) || m < 1 || m > 1440) throw new Error('since_minutes must be 1..1440');
  return { since_minutes: m };
}

function validateLogQuery(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const source = String(p.source || '').toLowerCase();
  if (source !== 'journal' && source !== 'file') throw new Error('source must be journal or file');
  const out = { source };
  if (source === 'journal') {
    if (p.unit) out.unit = cleanUnit(p.unit);
  } else {
    const filePath = cleanAbsPath(p.path);
    if (!filePath.startsWith('/var/log/')) throw new Error('file log path must be under /var/log/');
    out.path = filePath;
  }
  out.lines = p.lines === undefined ? 200 : Number(p.lines);
  if (!Number.isInteger(out.lines) || out.lines < 1 || out.lines > 2000) throw new Error('lines must be 1..2000');
  if (p.grep) {
    const g = String(p.grep);
    if (g.length > 200 || g.includes('\0')) throw new Error('grep filter too long');
    out.grep = g;
  }
  if (p.priority) {
    const prio = String(p.priority).toLowerCase();
    if (!['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'].includes(prio)) {
      throw new Error('invalid journal priority');
    }
    out.priority = prio;
  }
  if (p.since_hours !== undefined) {
    const h = Number(p.since_hours);
    if (!Number.isInteger(h) || h < 0 || h > 24 * 31) throw new Error('since_hours out of range');
    if (h > 0) out.since_hours = h;
  }
  return out;
}

function validateNetCheck(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const host = String(p.host || '').trim();
  if (!host || (!hostPattern.test(host) && !net.isIP(host))) {
    throw new Error('invalid host');
  }
  const port = p.port === undefined ? 0 : Number(p.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('port must be 0..65535');
  return port > 0 ? { host, port } : { host };
}

function validateFilePath(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { path: cleanAbsPath(p.path) };
}

function validateFileList(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const offset = p.offset === undefined ? 0 : Number(p.offset);
  if (!Number.isInteger(offset) || offset < 0 || offset > LIMITS.MAX_LIST_OFFSET) {
    throw new Error('invalid offset');
  }
  return { path: cleanAbsPath(p.path), show_hidden: Boolean(p.show_hidden), offset };
}

function validateFileRead(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const offset = p.offset === undefined ? 0 : Number(p.offset);
  const length = p.length === undefined ? LIMITS.MAX_FILE_READ : Number(p.length);
  if (!Number.isInteger(offset) || offset < 0) throw new Error('invalid offset');
  if (!Number.isInteger(length) || length < 1 || length > LIMITS.MAX_FILE_READ) {
    throw new Error('length must be 1..65536');
  }
  return { path: cleanAbsPath(p.path), offset, length };
}

function validateFileWrite(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const filePath = cleanAbsPath(p.path);
  const b64 = String(p.content_base64 || '');
  const raw = Buffer.from(b64, 'base64');
  if (raw.length > LIMITS.MAX_FILE_WRITE) throw new Error('file write exceeds 64 KiB');
  const out = { path: filePath, content_base64: b64 };
  if (p.if_match_sha256) {
    if (!sha256Re.test(String(p.if_match_sha256))) throw new Error('invalid if_match_sha256');
    out.if_match_sha256 = String(p.if_match_sha256).toLowerCase();
  }
  if (p.create_only) out.create_only = true;
  return out;
}

function validateFileUpload(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const filePath = cleanAbsPath(p.path);
  const uploadId = String(p.upload_id || '').trim();
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(uploadId)) throw new Error('invalid upload_id');
  const offset = Number(p.offset ?? 0);
  if (!Number.isInteger(offset) || offset < 0 || offset > LIMITS.MAX_UPLOAD_SIZE) throw new Error('invalid offset');
  const b64 = String(p.content_base64 || '');
  const raw = Buffer.from(b64, 'base64');
  if (raw.length > LIMITS.MAX_FILE_WRITE) throw new Error('chunk exceeds 64 KiB');
  const out = { path: filePath, upload_id: uploadId, offset, content_base64: b64 };
  if (p.final) out.final = true;
  if (p.total_size !== undefined) {
    const ts = Number(p.total_size);
    if (!Number.isInteger(ts) || ts < 0 || ts > LIMITS.MAX_UPLOAD_SIZE) throw new Error('invalid total_size');
    out.total_size = ts;
  }
  if (p.sha256) {
    if (!sha256Re.test(String(p.sha256))) throw new Error('invalid sha256');
    out.sha256 = String(p.sha256).toLowerCase();
  }
  if (p.overwrite) out.overwrite = true;
  if (p.if_match_sha256) {
    if (!sha256Re.test(String(p.if_match_sha256))) throw new Error('invalid if_match_sha256');
    out.if_match_sha256 = String(p.if_match_sha256).toLowerCase();
  }
  return out;
}

function validateFileArchive(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (!Array.isArray(p.sources) || p.sources.length === 0 || p.sources.length > LIMITS.MAX_ARCHIVE_ITEMS) {
    throw new Error('sources must have 1..200 paths');
  }
  const format = String(p.format || '').toLowerCase();
  if (!['tar', 'tar.gz', 'zip'].includes(format)) throw new Error('format must be tar, tar.gz or zip');
  return {
    sources: p.sources.map(cleanAbsPath),
    dest: cleanAbsPath(p.dest),
    format,
    overwrite: Boolean(p.overwrite),
  };
}

function validateFileExtract(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { path: cleanAbsPath(p.path), dest: cleanAbsPath(p.dest), overwrite: Boolean(p.overwrite) };
}

function validateFileMkdir(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { path: cleanAbsPath(p.path), parents: Boolean(p.parents) };
}

function validateFileTransfer(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { from: cleanAbsPath(p.from), to: cleanAbsPath(p.to), overwrite: Boolean(p.overwrite) };
}

function validateFileDelete(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return { path: cleanAbsPath(p.path), recursive: Boolean(p.recursive) };
}

function validateFileChmod(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const mode = String(p.mode || '').trim();
  if (!octalModePattern.test(mode)) throw new Error('mode must be an octal permission string like 0644');
  return { path: cleanAbsPath(p.path), mode, recursive: Boolean(p.recursive) };
}

function validateFileChown(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const owner = p.owner ? String(p.owner).trim() : '';
  const group = p.group ? String(p.group).trim() : '';
  if (!owner && !group) throw new Error('owner or group is required');
  const validIdOrName = (v) => /^[a-z0-9_.-]{1,32}$/i.test(v) || /^\d{1,10}$/.test(v);
  if (owner && !validIdOrName(owner)) throw new Error('invalid owner');
  if (group && !validIdOrName(group)) throw new Error('invalid group');
  return { path: cleanAbsPath(p.path), owner, group, recursive: Boolean(p.recursive) };
}

function validatePower(p) {
  if (!p || Object.keys(p).length === 0) return { delay_seconds: 0, reason: '' };
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const delay = Number(p.delay_seconds ?? 0);
  if (!Number.isInteger(delay) || delay < 0 || delay > 86400) {
    throw new Error('delay_seconds must be between 0 and 86400');
  }
  const reason = String(p.reason || '').trim();
  if (reason.length > 200) throw new Error('reason must be at most 200 characters');
  return { delay_seconds: delay, reason };
}

function validateDiskCleanup(p) {
  if (!p || Object.keys(p).length === 0) {
    return { journal_days: 14, package_cache: false, docker_prune: false };
  }
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const days = p.journal_days === undefined || p.journal_days === 0 ? 14 : Number(p.journal_days);
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    throw new Error('journal_days must be between 1 and 365');
  }
  return {
    journal_days: days,
    package_cache: Boolean(p.package_cache),
    docker_prune: Boolean(p.docker_prune),
  };
}

function cleanPackages(pkgs, allowEmpty, checkProtected) {
  const list = Array.isArray(pkgs) ? pkgs : [];
  if (!allowEmpty && list.length === 0) throw new Error('at least one package name is required');
  if (list.length > 100) throw new Error('at most 100 packages per operation');
  const out = [];
  const seen = new Set();
  for (const raw of list) {
    const n = String(raw || '').trim();
    if (!pkgPattern.test(n)) throw new Error(`invalid package name "${n}"`);
    if (checkProtected && isProtectedPackage(n)) {
      throw new Error(`${n} is an essential package and cannot be removed`);
    }
    if (!seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

function validatePackages(allowEmpty, remove) {
  return (p) => {
    const obj = p || {};
    if (!isPlainObject(obj)) throw new Error('invalid parameters');
    if (obj.purge && !remove) throw new Error('purge is only valid for package.remove');
    const packages = cleanPackages(obj.packages, allowEmpty, remove);
    return { packages, purge: Boolean(obj.purge) };
  };
}

function cleanUserName(n) {
  const s = String(n || '').trim();
  if (!userPattern.test(s)) {
    throw new Error(`invalid name "${s}" (lowercase letters, digits, _ and -, up to 32 characters)`);
  }
  return s;
}

function validateUserName(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const username = cleanUserName(p.username);
  if (username === 'root') throw new Error('the root account cannot be changed');
  return { username };
}

function validateUserCreate(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const username = cleanUserName(p.username);
  const shell = p.shell ? String(p.shell) : '/bin/bash';
  if (!['/bin/bash', '/bin/zsh', '/bin/sh', '/usr/sbin/nologin'].includes(shell)) {
    throw new Error('shell must be /bin/bash, /bin/zsh, /bin/sh or /usr/sbin/nologin');
  }
  const comment = String(p.comment || '').trim();
  if (comment.length > 100 || /[:,=]/.test(comment)) {
    throw new Error('comment must be at most 100 printable characters without ":", "," or "="');
  }
  const primaryGroup = p.primary_group ? cleanUserName(p.primary_group) : '';
  const groups = Array.isArray(p.groups) ? [...new Set(p.groups.map(cleanUserName))] : [];
  if (groups.length > 64) throw new Error('too many groups');
  const createHome = Boolean(p.create_home);
  const sshKey = String(p.ssh_key || '').trim();
  if (sshKey) {
    if (sshKey.length > 4096 || !/^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]+( [^\r\n]+)?$/.test(sshKey)) {
      throw new Error('ssh_key must be a single OpenSSH public key line');
    }
    if (!createHome) throw new Error('an SSH key needs a home directory (create_home)');
  }
  return {
    username,
    shell,
    comment,
    create_home: createHome,
    primary_group: primaryGroup,
    groups,
    ssh_key: sshKey,
  };
}

function validateUserDelete(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const username = cleanUserName(p.username);
  if (username === 'root') throw new Error('the root account cannot be deleted');
  return { username, remove_home: Boolean(p.remove_home) };
}

function validateGroupCreate(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const name = cleanUserName(p.name);
  const gid = Number(p.gid ?? 0);
  if (gid !== 0 && (!Number.isInteger(gid) || gid < 1000 || gid > 60000)) {
    throw new Error('gid must be between 1000 and 60000');
  }
  return { name, gid };
}

function validateGroupMembers(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const group = cleanUserName(p.group);
  const add = Array.isArray(p.add) ? [...new Set(p.add.map(cleanUserName))] : [];
  const remove = Array.isArray(p.remove) ? [...new Set(p.remove.map(cleanUserName))] : [];
  if (add.length + remove.length === 0) throw new Error('nothing to change');
  if (remove.includes('root')) throw new Error('root cannot be removed from groups');
  return { group, add, remove };
}

function cleanRollback(n) {
  const v = Number(n ?? 0);
  if (v === 0) return 60;
  if (v < 0) return 0;
  if (!Number.isInteger(v) || v < 15 || v > 300) {
    throw new Error('rollback_seconds must be between 15 and 300 (or -1 to disable)');
  }
  return v;
}

function cleanPortSpec(s) {
  const v = String(s || '').trim();
  if (!v) return '';
  if (!portSpecPattern.test(v)) throw new Error('port must be a number or range like 8000:8100');
  const [a, b] = v.split(/[: -]/).map((x) => Number.parseInt(x, 10));
  const hi = b ?? a;
  if (a < 1 || hi > 65535 || hi < a) throw new Error('ports must be 1..65535 and ascending');
  return a === hi ? String(a) : `${a}:${hi}`;
}

function cleanCIDR(s) {
  const v = String(s || '').trim();
  if (!v || v === 'any' || v === 'anywhere') return '';
  const [ip, mask] = v.split('/');
  const kind = net.isIP(ip);
  if (!kind) throw new Error('source must be an IP address or CIDR');
  if (mask !== undefined) {
    const prefix = Number.parseInt(mask, 10);
    const max = kind === 4 ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) throw new Error('invalid CIDR prefix');
    return `${ip}/${prefix}`;
  }
  return ip;
}

function validateFirewallRule(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const action = String(p.action || '').toLowerCase();
  if (!['allow', 'deny', 'reject'].includes(action)) throw new Error('action must be allow, deny or reject');
  const direction = String(p.direction || 'in').toLowerCase();
  if (direction !== 'in' && direction !== 'out') throw new Error('direction must be in or out');
  const proto = String(p.proto || 'tcp').toLowerCase();
  if (!['tcp', 'udp', 'any'].includes(proto)) throw new Error('proto must be tcp, udp or any');
  const port = cleanPortSpec(p.port);
  if (port && proto === 'any') throw new Error('a port needs proto tcp or udp');
  const source = cleanCIDR(p.source);
  if (!port && !source && action !== 'allow') {
    throw new Error('a deny/reject rule needs a port or a source');
  }
  const comment = String(p.comment || '').trim();
  if (comment.length > 64 || !/^[A-Za-z0-9 ._/-]*$/.test(comment)) {
    throw new Error('comment must be at most 64 letters, digits, spaces or ._/-');
  }
  return {
    action,
    direction,
    proto,
    port,
    source,
    comment,
    override_safety: Boolean(p.override_safety),
    rollback_seconds: cleanRollback(p.rollback_seconds),
  };
}

function validateFirewallDelete(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const id = String(p.id || '').trim();
  if (!ruleIdPattern.test(id)) throw new Error('invalid rule id');
  return {
    id,
    override_safety: Boolean(p.override_safety),
    rollback_seconds: cleanRollback(p.rollback_seconds),
  };
}

function validateFirewallToggle(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  return {
    enabled: Boolean(p.enabled),
    override_safety: Boolean(p.override_safety),
    rollback_seconds: cleanRollback(p.rollback_seconds),
  };
}

function validateAgentUpdate(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const version = String(p.version || '').trim();
  const asset = String(p.asset || '').trim();
  const sha256 = String(p.sha256 || '').trim().toLowerCase();
  if (!releaseTagRe.test(version)) throw new Error('version must be a release tag such as v0.5.2');
  if (!Object.values(AGENT_RELEASE_ASSETS).includes(asset)) throw new Error('asset must be an agent release binary');
  if (!sha256Re.test(sha256)) throw new Error('sha256 must be a 64-character hex digest');
  return { version, asset, sha256 };
}

function validateBackupRun(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (!isUuid(p.job_id)) throw new Error('invalid job_id');
  const kind = String(p.kind || '');
  if (!['filesystem', 'full', 'config', 'postgres', 'mysql', 'docker_volumes'].includes(kind)) {
    throw new Error('invalid backup kind');
  }
  const paths = Array.isArray(p.paths) ? p.paths : [];
  const excludes = Array.isArray(p.excludes) ? p.excludes : [];
  const targets = Array.isArray(p.targets) ? p.targets : [];
  const tags = Array.isArray(p.tags) ? p.tags : [];
  if (paths.length > 100 || excludes.length > 250 || targets.length > 100 || tags.length > 10) {
    throw new Error('too many backup paths/targets/tags');
  }
  for (const s of paths) {
    if (!bkPath.test(String(s)) || String(s).includes('..')) throw new Error('invalid backup path');
  }
  for (const s of excludes) {
    if (!bkGlob.test(String(s)) || String(s).startsWith('-') || String(s).includes('..')) {
      throw new Error('invalid exclude pattern');
    }
  }
  for (const s of [...targets, ...tags]) {
    if (!bkName.test(String(s))) throw new Error('invalid target or tag');
  }
  const bw = Number(p.bandwidth_kbps ?? 0);
  if (!Number.isInteger(bw) || bw < 0 || bw > 10_000_000) throw new Error('invalid bandwidth_kbps');
  return { job_id: p.job_id, kind, paths, excludes, targets, tags, bandwidth_kbps: bw };
}

function validateBackupRepo(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (!isUuid(p.destination_id) || (p.job_id && !isUuid(p.job_id))) throw new Error('invalid destination_id or job_id');
  const pct = Number(p.read_data_percent ?? 0);
  if (!Number.isInteger(pct) || pct < 0 || pct > 100) throw new Error('invalid read_data_percent');
  if (p.snapshot_id && !bkSnap.test(String(p.snapshot_id))) throw new Error('invalid snapshot_id');
  return {
    job_id: p.job_id || undefined,
    destination_id: p.destination_id,
    read_data_percent: pct || undefined,
    snapshot_id: p.snapshot_id || undefined,
  };
}

function validateBackupForget(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (!isUuid(p.destination_id) || !Array.isArray(p.snapshot_ids) || p.snapshot_ids.length === 0 || p.snapshot_ids.length > 500) {
    throw new Error('invalid backup.forget parameters');
  }
  for (const s of p.snapshot_ids) {
    if (!bkSnap.test(String(s))) throw new Error('invalid snapshot_id');
  }
  return { destination_id: p.destination_id, snapshot_ids: p.snapshot_ids, prune: Boolean(p.prune) };
}

function validRestorePaths(target, paths) {
  if (target && (!bkPath.test(target) || target.includes('..'))) return false;
  if (paths.length > 100) return false;
  for (const s of paths) {
    if (!bkPath.test(String(s)) || String(s).includes('..')) return false;
  }
  return true;
}

function validateRestorePreflight(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const mode = String(p.mode || '');
  const paths = Array.isArray(p.paths) ? p.paths : [];
  if (
    (p.job_id && !isUuid(p.job_id)) ||
    !isUuid(p.destination_id) ||
    !bkSnap.test(String(p.snapshot_id || '')) ||
    !['original', 'alternate'].includes(mode) ||
    Number(p.size_bytes ?? 0) < 0 ||
    !validRestorePaths(p.target_path || '', paths) ||
    (mode === 'alternate' && !p.target_path)
  ) {
    throw new Error('invalid restore preflight parameters');
  }
  return {
    job_id: p.job_id || undefined,
    destination_id: p.destination_id,
    snapshot_id: p.snapshot_id,
    mode,
    target_path: p.target_path || '',
    paths,
    size_bytes: Number(p.size_bytes ?? 0),
    overwrite: Boolean(p.overwrite),
    kind: p.kind || undefined,
  };
}

function validateRestoreRun(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  const kind = String(p.kind || '');
  const mode = String(p.mode || '');
  const paths = Array.isArray(p.paths) ? p.paths : [];
  const targets = Array.isArray(p.targets) ? p.targets : [];
  if (
    !isUuid(p.job_id) ||
    !isUuid(p.destination_id) ||
    !bkSnap.test(String(p.snapshot_id || '')) ||
    !['full', 'directory', 'file', 'postgres', 'mysql', 'docker_volume', 'config'].includes(kind) ||
    !['original', 'alternate'].includes(mode) ||
    !validRestorePaths(p.target_path || '', paths) ||
    targets.length > 100 ||
    (mode === 'alternate' && !p.target_path)
  ) {
    throw new Error('invalid restore parameters');
  }
  for (const t of targets) {
    if (!bkName.test(String(t))) throw new Error('invalid restore target');
  }
  if (p.target_database && !bkName.test(String(p.target_database))) throw new Error('invalid target_database');
  return {
    job_id: p.job_id,
    destination_id: p.destination_id,
    snapshot_id: p.snapshot_id,
    kind,
    mode,
    target_path: p.target_path || '',
    paths,
    targets,
    target_database: p.target_database || '',
    overwrite: Boolean(p.overwrite),
  };
}

function validateRestoreTest(p) {
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (!isUuid(p.test_id) || !isUuid(p.destination_id) || !bkSnap.test(String(p.snapshot_id || '')) || !p.kind || String(p.kind).length > 32) {
    throw new Error('invalid restore test parameters');
  }
  if (p.sandbox_dir) {
    if (!String(p.sandbox_dir).startsWith('/tmp/hostkit-restore-test-') || !bkPath.test(p.sandbox_dir) || p.sandbox_dir.includes('..')) {
      throw new Error('invalid sandbox_dir');
    }
  }
  return {
    test_id: p.test_id,
    destination_id: p.destination_id,
    snapshot_id: p.snapshot_id,
    kind: p.kind,
    sandbox_dir: p.sandbox_dir || '',
  };
}

function validateSnapshot(withDescription) {
  return (p) => {
    if (!isPlainObject(p)) throw new Error('invalid parameters');
    if (
      !isUuid(p.snapshot_id) ||
      !['local_fs', 'vm', 'cloud_provider'].includes(p.kind) ||
      !['zfs', 'lvm', 'btrfs'].includes(p.provider) ||
      !snapVolume.test(String(p.volume || '')) ||
      String(p.volume || '').includes('..') ||
      !bkName.test(String(p.name || ''))
    ) {
      throw new Error('invalid snapshot parameters (provider zfs/lvm/btrfs, volume, name)');
    }
    const desc = withDescription ? String(p.description || '') : '';
    if (desc.length > 500) throw new Error('description too long');
    return {
      snapshot_id: p.snapshot_id,
      kind: p.kind,
      provider: p.provider,
      volume: p.volume,
      name: p.name,
      ...(desc ? { description: desc } : {}),
    };
  };
}

function validateSnapshotList(p) {
  if (!p || Object.keys(p).length === 0) return { kind: '', provider: '' };
  if (!isPlainObject(p)) throw new Error('invalid parameters');
  if (p.kind && !['local_fs', 'vm', 'cloud_provider'].includes(p.kind)) throw new Error('invalid kind');
  if (p.provider && !['zfs', 'lvm', 'btrfs'].includes(p.provider)) throw new Error('invalid provider');
  return { kind: p.kind || '', provider: p.provider || '' };
}

const REGISTRY = new Map();

function reg(def) {
  REGISTRY.set(def.type, {
    destructive: false,
    privileged: false,
    read_only: false,
    ...def,
  });
}

// Core
reg({ type: 'agent.ping', title: 'Agent ping', description: 'Checks that the agent is alive and responding on the operations channel.', read_only: true, default_timeout_sec: 15, max_timeout_sec: 60 });
reg({ type: 'system.inventory', title: 'System inventory', description: 'Collects OS, hardware, disk, network and service inventory on demand.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 120 });
reg({ type: 'agent.update', title: 'Update agent', description: 'Downloads a published agent release, verifies its SHA-256, replaces the binary and restarts the agent.', destructive: true, privileged: true, default_timeout_sec: 300, max_timeout_sec: 600, validate: validateAgentUpdate });
reg({ type: 'agent.restart', title: 'Restart agent', description: 'Restarts the agent process; the service manager starts it again.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120 });

// System & power
reg({ type: 'system.reboot', title: 'Reboot server', description: 'Schedules a reboot (immediately or after a delay) with a reason.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validatePower });
reg({ type: 'system.shutdown', title: 'Shut down server', description: 'Schedules a power-off (immediately or after a delay) with a reason.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validatePower });
reg({ type: 'system.cancel_shutdown', title: 'Cancel scheduled shutdown', description: 'Cancels a scheduled reboot or shutdown.', privileged: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'system.disk_cleanup', title: 'Disk cleanup', description: 'Cleans the package cache, vacuums journal logs older than N days and optionally prunes unused Docker data.', destructive: true, privileged: true, default_timeout_sec: 600, max_timeout_sec: 1800, validate: validateDiskCleanup });

// Processes, services, Docker, logs, network
reg({ type: 'process.list', title: 'List processes', description: 'Lists running processes with CPU, memory, user and redacted command line.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'process.signal', title: 'Signal process', description: 'Sends TERM, INT, HUP or KILL to a process.', destructive: true, privileged: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateProcessSignal });

reg({ type: 'service.list', title: 'List services', description: 'Discovers systemd services with active and boot states.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'service.status', title: 'Service status', description: 'Shows state, uptime, main PID and resource usage of a systemd unit.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateServiceUnit });
reg({ type: 'service.config', title: 'Service configuration', description: 'Shows the unit file and drop-ins of a systemd unit.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateServiceUnit });
reg({ type: 'service.logs', title: 'Service logs', description: 'Reads recent journal entries of a systemd unit.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateServiceLogs });
reg({ type: 'service.action', title: 'Control service', description: 'Starts, stops, restarts, reloads, enables or disables a systemd unit.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateServiceAction });

reg({ type: 'docker.info', title: 'Docker status', description: 'Docker daemon status, version and disk usage.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'docker.containers', title: 'List containers', description: 'Lists containers with state and image.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateDockerList });
reg({ type: 'docker.inspect', title: 'Inspect container', description: "Returns a container's configuration and state.", read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateDockerId });
reg({ type: 'docker.stats', title: 'Container stats', description: 'One-shot CPU, memory, network and block I/O usage of a container.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateDockerId });
reg({ type: 'docker.logs', title: 'Container logs', description: 'Reads recent stdout/stderr of a container.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateDockerLogs });
reg({ type: 'docker.images', title: 'List images', description: 'Lists local Docker images.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'docker.volumes', title: 'List volumes', description: 'Lists Docker volumes.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'docker.networks', title: 'List networks', description: 'Lists Docker networks.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'docker.events', title: 'Docker events', description: 'Returns Docker events from a recent time window.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateDockerEvents });
reg({ type: 'docker.action', title: 'Control container', description: 'Starts, stops, restarts, pauses or unpauses a container.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateDockerAction });
reg({ type: 'docker.image_pull', title: 'Pull image', description: 'Pulls an image from its registry.', privileged: true, default_timeout_sec: 600, max_timeout_sec: 1200, validate: validateDockerImagePull });
reg({ type: 'docker.image_remove', title: 'Remove image', description: 'Removes a local image.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateDockerImageRemove });

reg({ type: 'log.sources', title: 'List log sources', description: 'Lists journal availability and readable files under /var/log.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'log.query', title: 'Read logs', description: 'Reads the systemd journal or a file under /var/log with optional filters.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateLogQuery });
reg({ type: 'net.info', title: 'Network details', description: 'Interfaces, addresses, routes, DNS and listening ports.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60 });
reg({ type: 'net.check', title: 'Connectivity check', description: 'Resolves a host name and optionally tests a TCP connection.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateNetCheck });

// Files
reg({ type: 'file.upload', title: 'Upload file chunk', description: 'Writes one chunk of a chunked upload (up to 64 KiB).', privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateFileUpload });
reg({ type: 'file.dirsize', title: 'Calculate size', description: 'Totals the size and entry count of a directory tree.', read_only: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 180, validate: validateFilePath });
reg({ type: 'file.archive', title: 'Create archive', description: 'Creates a ZIP, TAR or TAR.GZ archive from files and folders.', privileged: true, default_timeout_sec: 300, max_timeout_sec: 600, validate: validateFileArchive });
reg({ type: 'file.extract', title: 'Extract archive', description: 'Extracts a ZIP, TAR or TAR.GZ archive into a folder.', destructive: true, privileged: true, default_timeout_sec: 300, max_timeout_sec: 600, validate: validateFileExtract });
reg({ type: 'file.list', title: 'List directory', description: "Lists entries of a directory inside the agent's allowed file roots.", read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateFileList });
reg({ type: 'file.stat', title: 'Stat path', description: 'Returns type, size, mode, owner and modification time of a path.', read_only: true, default_timeout_sec: 15, max_timeout_sec: 60, validate: validateFilePath });
reg({ type: 'file.read', title: 'Read file', description: 'Reads up to 64 KiB of a regular file.', read_only: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateFileRead });
reg({ type: 'file.write', title: 'Write file', description: 'Atomically writes a file (up to 64 KiB).', destructive: true, privileged: true, default_timeout_sec: 30, max_timeout_sec: 60, validate: validateFileWrite });
reg({ type: 'file.mkdir', title: 'Create directory', description: 'Creates a directory.', privileged: true, default_timeout_sec: 15, max_timeout_sec: 60, validate: validateFileMkdir });
reg({ type: 'file.rename', title: 'Rename or move', description: 'Renames or moves a path within the allowed file roots.', destructive: true, privileged: true, default_timeout_sec: 30, max_timeout_sec: 120, validate: validateFileTransfer });
reg({ type: 'file.delete', title: 'Delete path', description: 'Deletes a file or directory.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 300, validate: validateFileDelete });
reg({ type: 'file.chmod', title: 'Change permissions', description: 'Changes permission bits of a path.', destructive: true, privileged: true, default_timeout_sec: 30, max_timeout_sec: 120, validate: validateFileChmod });
reg({ type: 'file.chown', title: 'Change owner', description: 'Changes the owner and/or group of a path.', destructive: true, privileged: true, default_timeout_sec: 30, max_timeout_sec: 120, validate: validateFileChown });
reg({ type: 'file.copy', title: 'Copy', description: 'Copies a file or directory within the allowed file roots.', privileged: true, default_timeout_sec: 120, max_timeout_sec: 300, validate: validateFileTransfer });

// Packages, users, groups, firewall
reg({ type: 'package.list', title: 'List installed packages', description: 'Lists installed packages.', read_only: true, default_timeout_sec: 120, max_timeout_sec: 240 });
reg({ type: 'package.check_updates', title: 'Check for updates', description: 'Lists available package updates.', read_only: true, default_timeout_sec: 300, max_timeout_sec: 600 });
reg({ type: 'package.reboot_required', title: 'Reboot required', description: 'Reports whether installed updates require a reboot.', read_only: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'package.upgrade', title: 'Upgrade packages', description: 'Upgrades the given packages, or every package when none are given.', destructive: true, privileged: true, default_timeout_sec: 1800, max_timeout_sec: 3600, validate: validatePackages(true, false) });
reg({ type: 'package.install', title: 'Install packages', description: 'Installs the given packages.', privileged: true, default_timeout_sec: 1200, max_timeout_sec: 3600, validate: validatePackages(false, false) });
reg({ type: 'package.remove', title: 'Remove packages', description: 'Removes the given packages.', destructive: true, privileged: true, default_timeout_sec: 1200, max_timeout_sec: 3600, validate: validatePackages(false, true) });

reg({ type: 'user.list', title: 'List users', description: 'Lists local accounts.', read_only: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'group.list', title: 'List groups', description: 'Lists local groups.', read_only: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'user.create', title: 'Create user', description: 'Creates a local user.', privileged: true, default_timeout_sec: 60, max_timeout_sec: 300, validate: validateUserCreate });
reg({ type: 'user.delete', title: 'Delete user', description: 'Deletes a local user.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 300, validate: validateUserDelete });
reg({ type: 'user.lock', title: 'Lock user', description: 'Locks the password of a local user.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateUserName });
reg({ type: 'user.unlock', title: 'Unlock user', description: 'Unlocks the password of a local user.', privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateUserName });
reg({ type: 'group.create', title: 'Create group', description: 'Creates a local group.', privileged: true, default_timeout_sec: 60, max_timeout_sec: 120, validate: validateGroupCreate });
reg({ type: 'group.modify_members', title: 'Change group members', description: 'Adds users to or removes users from a group.', destructive: true, privileged: true, default_timeout_sec: 60, max_timeout_sec: 300, validate: validateGroupMembers });

reg({ type: 'firewall.status', title: 'Firewall status', description: 'Detects UFW, nftables or iptables and reports status.', read_only: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'firewall.rules', title: 'Firewall rules', description: 'Lists active firewall rules.', read_only: true, default_timeout_sec: 60, max_timeout_sec: 120 });
reg({ type: 'firewall.add_rule', title: 'Add firewall rule', description: 'Adds a firewall rule with automatic rollback protection.', destructive: true, privileged: true, default_timeout_sec: 120, max_timeout_sec: 600, validate: validateFirewallRule });
reg({ type: 'firewall.delete_rule', title: 'Delete firewall rule', description: 'Deletes a firewall rule.', destructive: true, privileged: true, default_timeout_sec: 120, max_timeout_sec: 600, validate: validateFirewallDelete });
reg({ type: 'firewall.toggle', title: 'Enable or disable firewall', description: 'Enables or disables the firewall.', destructive: true, privileged: true, default_timeout_sec: 120, max_timeout_sec: 600, validate: validateFirewallToggle });

// Backups, Restore, Snapshots
reg({ type: 'backup.run', title: 'Run backup', description: 'Creates an encrypted, incremental restic snapshot.', privileged: true, default_timeout_sec: 21600, max_timeout_sec: 86400, validate: validateBackupRun });
reg({ type: 'backup.init', title: 'Test / initialise backup destination', description: 'Verifies credentials and connectivity and initialises the repository.', privileged: true, default_timeout_sec: 300, max_timeout_sec: 900, validate: validateBackupRepo });
reg({ type: 'backup.check', title: 'Verify backup integrity', description: 'Checks repository structure and authenticates stored data.', privileged: true, read_only: true, default_timeout_sec: 7200, max_timeout_sec: 43200, validate: validateBackupRepo });
reg({ type: 'backup.forget', title: 'Expire backups', description: 'Removes snapshots selected by retention and prunes data.', privileged: true, destructive: true, default_timeout_sec: 7200, max_timeout_sec: 43200, validate: validateBackupForget });

reg({ type: 'restore.preflight', title: 'Restore preflight check', description: 'Checks free disk space and write permissions before restore.', privileged: true, read_only: true, default_timeout_sec: 300, max_timeout_sec: 900, validate: validateRestorePreflight });
reg({ type: 'restore.run', title: 'Restore from backup', description: 'Restores files, directories or databases from a recovery point.', privileged: true, destructive: true, default_timeout_sec: 21600, max_timeout_sec: 86400, validate: validateRestoreRun });
reg({ type: 'restore.test', title: 'Test restore', description: 'Restores a recovery point into an isolated sandbox and verifies checksums.', privileged: true, read_only: true, default_timeout_sec: 7200, max_timeout_sec: 43200, validate: validateRestoreTest });

reg({ type: 'snapshot.create', title: 'Create snapshot', description: 'Creates a point-in-time ZFS, LVM or Btrfs snapshot.', privileged: true, default_timeout_sec: 600, max_timeout_sec: 3600, validate: validateSnapshot(true) });
reg({ type: 'snapshot.rollback', title: 'Roll back to snapshot', description: 'Reverts a volume to a snapshot.', privileged: true, destructive: true, default_timeout_sec: 1800, max_timeout_sec: 7200, validate: validateSnapshot(false) });
reg({ type: 'snapshot.delete', title: 'Delete snapshot', description: 'Destroys a snapshot.', privileged: true, destructive: true, default_timeout_sec: 600, max_timeout_sec: 3600, validate: validateSnapshot(false) });
reg({ type: 'snapshot.list', title: 'List snapshots', description: 'Lists ZFS, LVM and Btrfs snapshots on the server.', privileged: true, read_only: true, default_timeout_sec: 120, max_timeout_sec: 600, validate: validateSnapshotList });

export function getDefinitions() {
  return [...REGISTRY.values()].sort((a, b) => a.type.localeCompare(b.type));
}

export function definitionJSON(d) {
  return {
    type: d.type,
    title: d.title,
    description: d.description,
    destructive: d.destructive,
    privileged: d.privileged,
    read_only: d.read_only,
    default_timeout_seconds: d.default_timeout_sec,
    max_timeout_seconds: d.max_timeout_sec,
  };
}

export function getDefinition(opType) {
  return REGISTRY.get(opType) || null;
}

export function validateOperation(opType, rawParams = {}, timeoutSeconds = 0) {
  const def = REGISTRY.get(opType);
  if (!def) {
    const err = new Error(`unknown operation type "${opType}"`);
    err.code = 'UNKNOWN_TYPE';
    throw err;
  }

  let timeout = Number(timeoutSeconds || 0);
  if (timeout === 0) timeout = def.default_timeout_sec;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > def.max_timeout_sec) {
    throw new Error(`timeout_seconds must be between 1 and ${def.max_timeout_sec}`);
  }

  const normalizedParams = def.validate ? def.validate(rawParams) : noParams(rawParams);
  const serialized = JSON.stringify(normalizedParams);
  if (Buffer.byteLength(serialized, 'utf8') > LIMITS.MAX_PARAMS) {
    throw new Error('operation params exceed maximum size');
  }

  return {
    request: { type: opType, params: normalizedParams, timeout_seconds: timeout },
    definition: def,
  };
}

export function normalizeCapabilities(cap = {}) {
  const cleanStr = (s, max) => String(s || '').replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, max);
  const cleanList = (arr) => {
    if (!Array.isArray(arr)) return [];
    if (arr.length > 64) throw new Error('capability list too long');
    return arr.map((s) => cleanStr(s, 64)).filter(Boolean).sort();
  };
  const maxConc = Number.isInteger(cap.max_concurrent) && cap.max_concurrent > 0 ? Math.min(cap.max_concurrent, 32) : 1;
  return {
    protocol_version: Number.isInteger(cap.protocol_version) ? cap.protocol_version : PROTOCOL_VERSION,
    agent_version: cleanStr(cap.agent_version, 64),
    operations: cleanList(cap.operations),
    privileged_helper: Boolean(cap.privileged_helper),
    file_roots: cleanList(cap.file_roots),
    features: cleanList(cap.features),
    max_concurrent: maxConc,
  };
}

export function capabilitiesSupport(caps, opType) {
  if (!caps || !Array.isArray(caps.operations)) return false;
  return caps.operations.includes(opType);
}

export function validateAgentReport(rep) {
  if (!isPlainObject(rep)) throw new Error('invalid JSON body');
  if (!AGENT_REPORTABLE_STATUSES.includes(rep.status)) {
    throw new Error(`status "${rep.status}" cannot be reported by an agent`);
  }
  if (rep.progress !== undefined && rep.progress !== null) {
    if (!Number.isInteger(rep.progress) || rep.progress < 0 || rep.progress > 100) {
      throw new Error('progress must be between 0 and 100');
    }
  }
  const msg = rep.message !== undefined ? String(rep.message) : '';
  const errStr = rep.error !== undefined ? String(rep.error) : '';
  const outStr = rep.output !== undefined ? String(rep.output) : '';
  if (Buffer.byteLength(msg, 'utf8') > LIMITS.MAX_MESSAGE) throw new Error('message exceeds limit');
  if (Buffer.byteLength(errStr, 'utf8') > LIMITS.MAX_ERROR) throw new Error('error exceeds limit');
  if (Buffer.byteLength(outStr, 'utf8') > LIMITS.MAX_OUTPUT_SUMMARY) throw new Error('output exceeds limit');
  if (rep.result !== undefined && rep.result !== null) {
    if (!isPlainObject(rep.result)) throw new Error('result must be a JSON object');
    if (Buffer.byteLength(JSON.stringify(rep.result), 'utf8') > LIMITS.MAX_RESULT) {
      throw new Error('result exceeds limit');
    }
  }
  if ((rep.status === 'failed' || rep.status === 'timed_out') && !errStr.trim()) {
    throw new Error('error is required for failed operations');
  }
  return {
    status: rep.status,
    progress: rep.progress ?? null,
    message: msg,
    output: outStr,
    result: rep.result ?? null,
    error: errStr,
  };
}

export function blockedByRestriction(opType, restrictions = []) {
  const has = new Set(Array.isArray(restrictions) ? restrictions : []);
  if (has.has('no_reboot') && (opType === 'system.reboot' || opType === 'system.shutdown')) return 'no_reboot';
  if (has.has('no_package_changes') && ['package.install', 'package.remove', 'package.upgrade'].includes(opType)) {
    return 'no_package_changes';
  }
  if (has.has('no_user_changes') && (opType.startsWith('user.') || opType.startsWith('group.')) && !opType.endsWith('.list')) {
    return 'no_user_changes';
  }
  if (has.has('no_firewall_changes') && ['firewall.add_rule', 'firewall.delete_rule', 'firewall.toggle'].includes(opType)) {
    return 'no_firewall_changes';
  }
  if (has.has('read_only_files') && opType.startsWith('file.') && !['file.list', 'file.read', 'file.stat', 'file.dirsize'].includes(opType)) {
    return 'read_only_files';
  }
  return '';
}
