import nodemailer from 'nodemailer';

function parseBool(v, def) {
  const s = String(v || '').trim().toLowerCase();
  if (['1', 'true', 'yes', 'on', 'ssl', 'tls'].includes(s)) return true;
  if (['0', 'false', 'no', 'off', 'starttls'].includes(s)) return false;
  return def;
}

export function smtpConfigFromEnv(env = process.env) {
  const port = Number.parseInt(String(env.SMTP_PORT || '').trim(), 10) || 0;
  const secure = parseBool(env.SMTP_SECURE, port === 465);
  const resolvedPort = port || (secure ? 465 : 587);
  const username = String(env.SMTP_USERNAME || '').trim();
  const from = String(env.SMTP_FROM || '').trim() || username;
  return {
    host: String(env.SMTP_HOST || '').trim(),
    port: resolvedPort,
    username,
    password: String(env.SMTP_PASSWORD || ''),
    secure,
    from,
  };
}

export function mergeSmtpConfig(base, override = {}) {
  const out = { ...base };
  if (override.host) {
    out.host = override.host;
    out.port = override.port || (override.secure ? 465 : 587);
    out.secure = Boolean(override.secure);
    out.username = override.username || '';
    out.password = override.password || '';
  }
  if (override.from) out.from = override.from;
  if (!out.from) out.from = out.username;
  return out;
}

export function sanitizeHeader(s) {
  return String(s || '').replace(/[\r\n]+/g, ' ');
}

export function parseRecipients(s) {
  return String(s || '')
    .split(/[,;\s]+/)
    .map((x) => x.trim())
    .filter((x) => x.includes('@'));
}

export async function sendMail(cfg, to, subject, body) {
  if (!cfg.host || !cfg.from) {
    throw new Error('SMTP is not configured (set SMTP_HOST and SMTP_USERNAME)');
  }
  if (!Array.isArray(to) || to.length === 0) {
    throw new Error('no recipients');
  }

  const transporter = nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    requireTLS: !cfg.secure,
    auth: cfg.username ? { user: cfg.username, pass: cfg.password } : undefined,
    connectionTimeout: 20_000,
    greetingTimeout: 20_000,
    socketTimeout: 20_000,
  });

  await transporter.sendMail({
    from: sanitizeHeader(cfg.from),
    to: to.map(sanitizeHeader).join(', '),
    subject: sanitizeHeader(subject),
    text: String(body || ''),
  });
}
