import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const REQUIRED_PIN_VARS = [
  'POSTGRES_IMAGE_DIGEST',
  'NODE_IMAGE_DIGEST',
  'OPEN_ASM_IMAGE_DIGEST',
  'OPEN_ASM_COMMIT_SHA',
  'USER_SCANNER_COMMIT_SHA',
] as const;

export const SHA256_DIGEST_REGEX = /^sha256:[a-f0-9]{64}$/;
export const GIT_COMMIT_SHA_REGEX = /^[a-f0-9]{40}$/;

export interface PinCheckResult {
  ok: boolean;
  errors: string[];
}

export function validatePins(env: Record<string, string | undefined>): PinCheckResult {
  const errors: string[] = [];

  for (const name of REQUIRED_PIN_VARS) {
    const raw = env[name]?.trim();
    if (!raw) {
      errors.push(`${name} is missing or empty`);
      continue;
    }
    if (raw.includes('PIN_REQUIRED')) {
      errors.push(`${name} still contains PIN_REQUIRED placeholder`);
      continue;
    }
    if (name.endsWith('_IMAGE_DIGEST')) {
      if (!SHA256_DIGEST_REGEX.test(raw)) {
        errors.push(`${name} must be an immutable digest matching sha256:<64 hex chars>`);
      }
    } else if (name.endsWith('_COMMIT_SHA')) {
      if (!GIT_COMMIT_SHA_REGEX.test(raw)) {
        errors.push(`${name} must be a full 40-char lowercase Git commit SHA`);
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

export function assertPinsResolved(env: Record<string, string | undefined>): void {
  const result = validatePins(env);
  if (!result.ok) {
    throw new Error(
      `Startup aborted: unresolved or invalid dependency pins:\n- ${result.errors.join('\n- ')}`,
    );
  }
}

export function scanFileForPinPlaceholders(filePath: string): string[] {
  const absolute = path.resolve(filePath);
  if (!fs.existsSync(absolute)) {
    return [];
  }
  const content = fs.readFileSync(absolute, 'utf8');
  const lines = content.split(/\r?\n/);
  const hits: string[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed.startsWith('#')) {
      continue;
    }
    if (line.includes('PIN_REQUIRED')) {
      hits.push(`${path.basename(absolute)}:${i + 1}: ${trimmed}`);
    }
  }
  return hits;
}

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === '::1' || normalized === 'localhost';
}

export interface GatewayConfig {
  nodeEnv: string;
  port: number;
  bindHost: string;
  singleUserMode: boolean;
  databaseUrl: string;
  allowedOrigin: string | null;
  initialSetupToken: string | null;
  sessionHmacSecret: string;
  sessionTtlHours: number;
  smtpConfigured: boolean;
  smtpHost: string | null;
  smtpPort: number;
  smtpUser: string | null;
  smtpPass: string | null;
  smtpFrom: string | null;
}

export function loadGatewayConfig(env: Record<string, string | undefined>): GatewayConfig {
  assertPinsResolved(env);

  const databaseUrl = env.DATABASE_URL?.trim();
  if (!databaseUrl) {
    throw new Error('Startup aborted: DATABASE_URL is required (PostgreSQL).');
  }
  if (!/^postgres(ql)?:\/\//i.test(databaseUrl)) {
    throw new Error('Startup aborted: DATABASE_URL must use postgres:// or postgresql:// scheme.');
  }

  const allowedOriginRaw = env.ALLOWED_ORIGIN?.trim() || '';
  if (allowedOriginRaw === '*') {
    throw new Error('Startup aborted: ALLOWED_ORIGIN must never be "*".');
  }
  if (allowedOriginRaw) {
    const parsed = new URL(allowedOriginRaw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('Startup aborted: ALLOWED_ORIGIN must use http:// or https://.');
    }
  }

  const port = Number.parseInt(env.PORT || '3000', 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Startup aborted: PORT must be a valid TCP port (1-65535).');
  }

  const sessionTtlHours = Number.parseInt(env.SESSION_TTL_HOURS || '12', 10);
  if (!Number.isInteger(sessionTtlHours) || sessionTtlHours < 1 || sessionTtlHours > 168) {
    throw new Error('Startup aborted: SESSION_TTL_HOURS must be between 1 and 168.');
  }

  const initialSetupToken = env.INITIAL_SETUP_TOKEN?.trim() || null;
  const sessionHmacSecret =
    env.SESSION_HMAC_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

  const smtpHost = env.SMTP_HOST?.trim() || null;
  const smtpFrom = env.SMTP_FROM?.trim() || null;
  const smtpPort = Number.parseInt(env.SMTP_PORT || '587', 10);

  const singleUserMode = env.SINGLE_USER_MODE?.trim().toLowerCase() === 'true';
  const bindHost = env.BIND_HOST?.trim() || (singleUserMode ? '127.0.0.1' : '0.0.0.0');
  if (singleUserMode && !isLoopbackHost(bindHost)) {
    throw new Error(
      `Startup aborted: SINGLE_USER_MODE=true is only allowed when BIND_HOST is loopback (127.0.0.1 or ::1), got "${bindHost}".`,
    );
  }

  return {
    nodeEnv: env.NODE_ENV?.trim() || 'production',
    port,
    bindHost,
    singleUserMode,
    databaseUrl,
    allowedOrigin: allowedOriginRaw || null,
    initialSetupToken,
    sessionHmacSecret,
    sessionTtlHours,
    smtpConfigured: Boolean(smtpHost && smtpFrom && Number.isInteger(smtpPort) && smtpPort > 0),
    smtpHost,
    smtpPort: Number.isInteger(smtpPort) ? smtpPort : 587,
    smtpUser: env.SMTP_USER?.trim() || null,
    smtpPass: env.SMTP_PASS?.trim() || null,
    smtpFrom,
  };
}
