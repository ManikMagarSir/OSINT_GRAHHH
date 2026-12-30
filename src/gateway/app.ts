import express, { type NextFunction, type Request, type Response } from 'express';
import { generateOpaqueToken, hashPassword, hashToken, verifyPassword, verifyTokenHash } from './crypto';
import type { GatewayStore } from './store';
import type { PublicUser, TargetRecord, TargetView, UserRecord } from './types';
import { normalizeEmail, validateAndNormalizeTarget } from './validation';
import {
  buildChallenge,
  checkBioContainsProof,
  checkDnsTxtProof,
  computeVerificationStatus,
  defaultVerificationProviders,
  isTargetCurrentlyVerified,
  VERIFICATION_TTL_DAYS,
  VERIFICATION_TTL_MS,
  type VerificationProviders,
} from './verification';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LOGIN_ATTEMPTS_PER_WINDOW = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

export interface GatewayAppOptions {
  store: GatewayStore;
  hmacSecret: string;
  sessionTtlHours?: number;
  allowedOrigin?: string | null;
  verificationProviders?: VerificationProviders;
  now?: () => Date;
}

interface AuthenticatedRequest extends Request {
  user?: UserRecord;
  sessionTokenHash?: string;
}

function toPublicUser(user: UserRecord): PublicUser {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    createdAt: user.createdAt.toISOString(),
  };
}

function toTargetView(target: TargetRecord, now: Date): TargetView {
  return {
    id: target.id,
    ownerId: target.ownerId,
    type: target.type,
    value: target.value,
    platform: target.platform,
    verification: computeVerificationStatus(target, now),
    createdAt: target.createdAt.toISOString(),
  };
}

function extractBearerToken(req: Request): string | null {
  const header = req.header('authorization');
  if (!header || !header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice('Bearer '.length).trim();
  return token.length > 0 ? token : null;
}

function isPgUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && 'code' in err && (err as { code?: string }).code === '23505';
}

export function createGatewayApp(options: GatewayAppOptions): express.Express {
  const {
    store,
    hmacSecret,
    sessionTtlHours = 12,
    allowedOrigin = null,
    verificationProviders = defaultVerificationProviders,
    now = () => new Date(),
  } = options;

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Baseline security headers & strict CORS (never wildcard).
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');

    const origin = req.header('origin');
    if (allowedOrigin && origin === allowedOrigin) {
      res.setHeader('Access-Control-Allow-Origin', allowedOrigin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // In-memory login attempt rate limiter (per IP + email).
  const loginAttempts = new Map<string, { count: number; resetAt: number }>();

  function checkLoginRateLimit(key: string): boolean {
    const currentMs = now().getTime();
    const entry = loginAttempts.get(key);
    if (!entry || entry.resetAt <= currentMs) {
      loginAttempts.set(key, { count: 1, resetAt: currentMs + LOGIN_WINDOW_MS });
      return true;
    }
    if (entry.count >= MAX_LOGIN_ATTEMPTS_PER_WINDOW) {
      return false;
    }
    entry.count += 1;
    return true;
  }

  async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const tokenHash = hashToken(token, hmacSecret);
    const active = await store.findActiveSessionByTokenHash(tokenHash, now());
    if (!active) {
      res.status(401).json({ error: 'Session is invalid or expired.' });
      return;
    }
    req.user = active.user;
    req.sessionTokenHash = tokenHash;
    next();
  }

  async function loadOwnedTarget(
    req: AuthenticatedRequest,
    res: Response,
    options: { requireVerified: boolean; actionOnDenied?: string },
  ): Promise<TargetRecord | null> {
    const targetId = String(req.params.id ?? '');
    if (!UUID_REGEX.test(targetId)) {
      res.status(400).json({ error: 'Invalid target identifier.' });
      return null;
    }
    const target = await store.findTargetById(targetId);
    if (!target) {
      res.status(404).json({ error: 'Target not found.' });
      return null;
    }
    if (target.ownerId !== req.user!.id) {
      await store.appendAuditLog({
        userId: req.user!.id,
        action: options.actionOnDenied ?? 'target.access_denied',
        targetId: target.id,
        detail: 'ownership_mismatch',
      });
      res.status(403).json({ error: 'Forbidden: you do not own this target.' });
      return null;
    }
    if (options.requireVerified && !isTargetCurrentlyVerified(target, now())) {
      const status = computeVerificationStatus(target, now()).status;
      await store.appendAuditLog({
        userId: req.user!.id,
        action: options.actionOnDenied ?? 'target.verification_denied',
        targetId: target.id,
        detail: `verification_status:${status}`,
      });
      res.status(403).json({
        error:
          status === 'expired'
            ? 'Forbidden: target verification has expired (30-day limit). Re-verify ownership before continuing.'
            : 'Forbidden: target ownership is not verified.',
        verificationStatus: status,
      });
      return null;
    }
    return target;
  }

  // Minimal liveness endpoint (no secrets, telemetry, or stack details).
  app.get('/healthz', (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok' });
  });

  // --- Auth Routes -----------------------------------------------------------

  app.get('/auth/status', async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const count = await store.countUsers();
      res.status(200).json({ needsInitialSetup: count === 0 });
    } catch (err) {
      next(err);
    }
  });

  app.post('/auth/setup', async (req: Request, res: Response, next: NextFunction) => {
    try {
      const emailRaw = req.body?.email;
      const passwordRaw = req.body?.password;
      if (typeof emailRaw !== 'string' || typeof passwordRaw !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }
      const email = normalizeEmail(emailRaw);
      if (passwordRaw.length < 10) {
        res.status(400).json({ error: 'Password must be at least 10 characters long.' });
        return;
      }
      const passwordHash = await hashPassword(passwordRaw);
      const user = await store.createFirstUserAsAdmin({ email, passwordHash });
      if (!user) {
        res.status(409).json({ error: 'Initial setup has already been completed.' });
        return;
      }
      await store.appendAuditLog({
        userId: user.id,
        action: 'auth.initial_admin_setup',
        targetId: null,
        detail: null,
      });
      const token = generateOpaqueToken(32);
      const expiresAt = new Date(now().getTime() + sessionTtlHours * 60 * 60 * 1000);
      await store.createSession({
        userId: user.id,
        tokenHash: hashToken(token, hmacSecret),
        expiresAt,
      });
      res.status(201).json({ token, expiresAt: expiresAt.toISOString(), user: toPublicUser(user) });
    } catch (err) {
      if (err instanceof Error && !isPgUniqueViolation(err)) {
        res.status(400).json({ error: err.message });
        return;
      }
      next(err);
    }
  });

  app.post('/auth/login', async (req: Request, res: Response, next: NextFunction) => {
    try {
      const emailRaw = req.body?.email;
      const passwordRaw = req.body?.password;
      if (typeof emailRaw !== 'string' || typeof passwordRaw !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }
      const email = emailRaw.trim().toLowerCase();
      const rateKey = `${req.ip || 'unknown'}:${email}`;
      if (!checkLoginRateLimit(rateKey)) {
        res.status(429).json({ error: 'Too many login attempts. Please wait and try again.' });
        return;
      }
      const user = await store.findUserByEmail(email);
      if (!user) {
        await store.appendAuditLog({
          userId: null,
          action: 'auth.login_failed',
          targetId: null,
          detail: 'unknown_account',
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }
      const valid = await verifyPassword(passwordRaw, user.passwordHash);
      if (!valid) {
        await store.appendAuditLog({
          userId: user.id,
          action: 'auth.login_failed',
          targetId: null,
          detail: 'invalid_password',
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }
      loginAttempts.delete(rateKey);
      const token = generateOpaqueToken(32);
      const expiresAt = new Date(now().getTime() + sessionTtlHours * 60 * 60 * 1000);
      await store.createSession({
        userId: user.id,
        tokenHash: hashToken(token, hmacSecret),
        expiresAt,
      });
      await store.appendAuditLog({
        userId: user.id,
        action: 'auth.login',
        targetId: null,
        detail: null,
      });
      res.status(200).json({ token, expiresAt: expiresAt.toISOString(), user: toPublicUser(user) });
    } catch (err) {
      next(err);
    }
  });

  app.post('/auth/logout', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      await store.revokeSessionByTokenHash(req.sessionTokenHash!, now());
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'auth.logout',
        targetId: null,
        detail: null,
      });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  app.get('/auth/me', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    res.status(200).json({ user: toPublicUser(req.user!) });
  });

  // Admin-only user creation (keeps self-hosted instance closed to public signup).
  app.post('/auth/users', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      if (req.user!.role !== 'admin') {
        res.status(403).json({ error: 'Forbidden: admin role required.' });
        return;
      }
      const emailRaw = req.body?.email;
      const passwordRaw = req.body?.password;
      const roleRaw = req.body?.role ?? 'owner';
      if (typeof emailRaw !== 'string' || typeof passwordRaw !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }
      if (roleRaw !== 'owner' && roleRaw !== 'admin') {
        res.status(400).json({ error: 'Role must be "owner" or "admin".' });
        return;
      }
      const email = normalizeEmail(emailRaw);
      const passwordHash = await hashPassword(passwordRaw);
      const created = await store.createUser({ email, passwordHash, role: roleRaw });
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'auth.user_created',
        targetId: null,
        detail: `role:${created.role}`,
      });
      res.status(201).json({ user: toPublicUser(created) });
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }
      if (err instanceof Error) {
        res.status(400).json({ error: err.message });
        return;
      }
      next(err);
    }
  });

  // --- Target Routes ---------------------------------------------------------

  app.get('/targets', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const targets = await store.listTargetsByOwner(req.user!.id);
      const ts = now();
      res.status(200).json({ targets: targets.map((t) => toTargetView(t, ts)) });
    } catch (err) {
      next(err);
    }
  });

  app.post('/targets', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const normalized = validateAndNormalizeTarget({
        type: req.body?.type,
        value: req.body?.value,
        platform: req.body?.platform,
      });
      const target = await store.createTarget({
        ownerId: req.user!.id,
        type: normalized.type,
        value: normalized.value,
        platform: normalized.platform,
      });
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'target.created',
        targetId: target.id,
        detail: `${target.type}:${target.platform ? `${target.platform}:` : ''}${target.value}`,
      });
      res.status(201).json({ target: toTargetView(target, now()) });
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        res.status(409).json({ error: 'You have already added this target.' });
        return;
      }
      if (err instanceof Error) {
        res.status(400).json({ error: err.message });
        return;
      }
      next(err);
    }
  });

  app.get('/targets/:id', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: false,
        actionOnDenied: 'target.read_denied',
      });
      if (!target) return;
      res.status(200).json({ target: toTargetView(target, now()) });
    } catch (err) {
      next(err);
    }
  });

  // Verification challenge creation & proof check.
  // Supports:
  //   POST /targets/:id/verify/challenge  -> issue new challenge
  //   POST /targets/:id/verify            -> check proof (or issue challenge if { action: "challenge" })
  async function handleChallengeCreation(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: false,
        actionOnDenied: 'target.verify_challenge_denied',
      });
      if (!target) return;

      const ts = now();
      const challengeData = buildChallenge(target, hmacSecret, ts);

      if (challengeData.method === 'email_otp') {
        if (!verificationProviders.sendEmailOtp) {
          res.status(503).json({
            error: 'Email verification is unavailable: SMTP relay is not configured on the gateway.',
          });
          return;
        }
        await verificationProviders.sendEmailOtp({
          to: target.value,
          code: challengeData.plaintextToken,
          expiresAt: challengeData.expiresAt,
        });
      }

      if (challengeData.method === 'profile_bio' && !verificationProviders.fetchProfileBio) {
        res.status(501).json({
          error:
            'Username profile bio verification is awaiting Phase 4 pinned platform rules. No unverified scraping is performed.',
        });
        return;
      }

      const stored = await store.createChallenge({
        targetId: target.id,
        method: challengeData.method,
        tokenHash: challengeData.tokenHash,
        recordName: challengeData.recordName,
        maxAttempts: 5,
        expiresAt: challengeData.expiresAt,
      });

      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'target.verification_challenge_issued',
        targetId: target.id,
        detail: `method:${challengeData.method}`,
      });

      // Security: never return the email OTP plaintext code in the HTTP response.
      res.status(201).json({
        challengeId: stored.id,
        method: stored.method,
        recordName: stored.recordName,
        token: challengeData.method === 'email_otp' ? undefined : challengeData.plaintextToken,
        instructions: challengeData.instructions,
        expiresAt: stored.expiresAt.toISOString(),
        validityDaysAfterProof: VERIFICATION_TTL_DAYS,
      });
    } catch (err) {
      next(err);
    }
  }

  app.post('/targets/:id/verify/challenge', requireAuth, handleChallengeCreation);

  app.post('/targets/:id/verify', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      if (req.body?.action === 'challenge') {
        await handleChallengeCreation(req, res, next);
        return;
      }

      const target = await loadOwnedTarget(req, res, {
        requireVerified: false,
        actionOnDenied: 'target.verify_denied',
      });
      if (!target) return;

      const ts = now();
      const challenge = await store.findLatestActiveChallenge(target.id, ts);
      if (!challenge) {
        res.status(400).json({ error: 'No active verification challenge found. Request a new challenge first.' });
        return;
      }
      if (challenge.attempts >= challenge.maxAttempts) {
        res.status(429).json({ error: 'Maximum verification attempts reached. Request a new challenge.' });
        return;
      }

      let verified = false;

      if (challenge.method === 'dns_txt') {
        if (!challenge.recordName) {
          res.status(500).json({ error: 'Challenge record is missing DNS hostname.' });
          return;
        }
        try {
          const txtRecords = await verificationProviders.resolveTxt(challenge.recordName);
          verified = checkDnsTxtProof(txtRecords, challenge.tokenHash, hmacSecret);
        } catch {
          verified = false;
        }
      } else if (challenge.method === 'email_otp') {
        const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
        if (!code) {
          res.status(400).json({ error: 'Verification code is required.' });
          return;
        }
        verified = verifyTokenHash(code, challenge.tokenHash, hmacSecret);
      } else if (challenge.method === 'profile_bio') {
        if (!verificationProviders.fetchProfileBio) {
          res.status(501).json({
            error: 'Username bio verification is awaiting Phase 4 pinned platform rules.',
          });
          return;
        }
        const bio = await verificationProviders.fetchProfileBio({
          platform: target.platform!,
          username: target.value,
        });
        verified = bio ? checkBioContainsProof(bio, challenge.tokenHash, hmacSecret) : false;
      }

      if (!verified) {
        const attempts = await store.incrementChallengeAttempts(challenge.id);
        await store.appendAuditLog({
          userId: req.user!.id,
          action: 'target.verification_failed',
          targetId: target.id,
          detail: `method:${challenge.method}:attempt:${attempts}`,
        });
        res.status(400).json({
          error: 'Proof of control could not be confirmed.',
          attemptsRemaining: Math.max(0, challenge.maxAttempts - attempts),
        });
        return;
      }

      const expiresAt = new Date(ts.getTime() + VERIFICATION_TTL_MS);
      await store.consumeChallenge(challenge.id, ts);
      const updated = await store.markTargetVerified(target.id, ts, expiresAt);

      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'target.verified',
        targetId: target.id,
        detail: `method:${challenge.method}:expires_at:${expiresAt.toISOString()}`,
      });

      res.status(200).json({ target: toTargetView(updated!, ts) });
    } catch (err) {
      next(err);
    }
  });

  app.delete('/targets/:id', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: false,
        actionOnDenied: 'target.delete_denied',
      });
      if (!target) return;

      const summary = `${target.type}:${target.platform ? `${target.platform}:` : ''}${target.value}`;
      await store.deleteTarget(target.id);
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'target.deleted',
        targetId: null,
        detail: `deleted:${summary}`,
      });
      res.status(204).end();
    } catch (err) {
      next(err);
    }
  });

  // --- Scan, Findings & Report Routes ----------------------------------------

  app.post('/targets/:id/scans', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: true,
        actionOnDenied: 'scan.denied',
      });
      if (!target) return;

      const scanModeRaw = req.body?.scanMode;
      const optInVulnerability = req.body?.optInVulnerabilityScan === true;

      if (target.type === 'domain') {
        const mode = scanModeRaw ?? 'discovery';
        if (mode !== 'discovery' && mode !== 'vulnerability') {
          res.status(400).json({ error: 'Domain scanMode must be "discovery" or "vulnerability".' });
          return;
        }
        if (mode === 'vulnerability' && !optInVulnerability) {
          res.status(400).json({
            error: 'Vulnerability scans require explicit opt-in (optInVulnerabilityScan: true).',
          });
          return;
        }
      }

      // Phase 2 boundary: authorization, ownership, and 30-day verification passed.
      // Upstream tool adapters are intentionally withheld until pinned specs are approved
      // for Phase 3 (open-asm) and Phase 4 (user-scanner).
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'scan.adapter_not_configured',
        targetId: target.id,
        detail: `type:${target.type}`,
      });

      const phaseLabel = target.type === 'domain' ? 'Phase 3 (open-asm)' : 'Phase 4 (user-scanner)';
      res.status(501).json({
        error: `Target is authorized and verified, but the ${phaseLabel} scan adapter is not enabled yet. Provide pinned source and API spec to proceed.`,
        code: 'ADAPTER_NOT_CONFIGURED',
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/scans/:id', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const scanId = String(req.params.id ?? '');
      if (!UUID_REGEX.test(scanId)) {
        res.status(400).json({ error: 'Invalid scan identifier.' });
        return;
      }
      const job = await store.findJobById(scanId);
      if (!job) {
        res.status(404).json({ error: 'Scan job not found.' });
        return;
      }
      const target = await store.findTargetById(job.targetId);
      if (!target || target.ownerId !== req.user!.id) {
        await store.appendAuditLog({
          userId: req.user!.id,
          action: 'scan.read_denied',
          targetId: job.targetId,
          detail: 'ownership_mismatch',
        });
        res.status(403).json({ error: 'Forbidden: you do not own this scan job.' });
        return;
      }
      res.status(200).json({
        scan: {
          id: job.id,
          targetId: job.targetId,
          tool: job.tool,
          scanMode: job.scanMode,
          status: job.status,
          startedAt: job.startedAt?.toISOString() ?? null,
          finishedAt: job.finishedAt?.toISOString() ?? null,
          error: job.error,
          createdAt: job.createdAt.toISOString(),
        },
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/targets/:id/findings', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: true,
        actionOnDenied: 'findings.read_denied',
      });
      if (!target) return;

      const findings = await store.listFindingsByTarget(target.id);
      res.status(200).json({
        targetId: target.id,
        findings: findings.map((f) => ({
          id: f.id,
          targetId: f.targetId,
          type: f.type,
          value: f.value,
          source: f.source,
          firstSeen: f.firstSeen.toISOString(),
          lastSeen: f.lastSeen.toISOString(),
          confidence: f.confidence,
          severity: f.severity,
          status: f.status,
          platform: f.platform,
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/targets/:id/report', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: true,
        actionOnDenied: 'report.read_denied',
      });
      if (!target) return;

      const findings = await store.listFindingsByTarget(target.id);
      res.status(200).json({
        target: toTargetView(target, now()),
        generatedAt: now().toISOString(),
        format: 'json',
        note: 'Ranked remediation steps and Markdown export are scheduled for Phase 6.',
        findingsCount: findings.length,
        findings: findings.map((f) => ({
          id: f.id,
          type: f.type,
          value: f.value,
          source: f.source,
          confidence: f.confidence,
          severity: f.severity,
          status: f.status,
          platform: f.platform,
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/audit-log', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const limitRaw = Number.parseInt(String(req.query.limit ?? '100'), 10);
      const limit = Number.isInteger(limitRaw) ? Math.min(Math.max(limitRaw, 1), 500) : 100;
      const entries = await store.listAuditLogs({
        userId: req.user!.role === 'admin' ? undefined : req.user!.id,
        limit,
      });
      res.status(200).json({
        entries: entries.map((e) => ({
          id: e.id,
          userId: e.userId,
          action: e.action,
          targetId: e.targetId,
          detail: e.detail,
          at: e.at.toISOString(),
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  // Safe error handler (never leaks stack traces or DB internals).
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Gateway error:', err instanceof Error ? err.message : err);
    res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}
