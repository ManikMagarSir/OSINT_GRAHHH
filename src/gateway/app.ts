import express, { type NextFunction, type Request, type Response } from 'express';
import { generateOpaqueToken, hashPassword, hashToken, verifyPassword, verifyTokenHash } from './crypto';
import { buildExposureGraph } from './graph';
import { runPassiveDomainAudit, type PassiveFindingCandidate } from './passiveDomainAudit';
import { buildRankedReport, renderReportMarkdown } from './report';
import type { GatewayStore } from './store';
import type {
  FindingRecord,
  FindingStatus,
  JobRecord,
  PublicUser,
  TargetRecord,
  TargetView,
  UserRecord,
} from './types';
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
const MAX_LOGIN_ATTEMPTS_PER_EMAIL = 20;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const CHALLENGE_RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_CHALLENGES_PER_HOUR = 5;

export interface GatewayAppOptions {
  store: GatewayStore;
  hmacSecret: string;
  initialSetupToken?: string | null;
  sessionTtlHours?: number;
  allowedOrigin?: string | null;
  storageMode?: 'postgres' | 'local-dev';
  singleUserMode?: boolean;
  singleUser?: UserRecord;
  verificationProviders?: VerificationProviders;
  passiveDomainAuditor?: (domain: string) => Promise<PassiveFindingCandidate[]>;
  now?: () => Date;
}

const TRIAGE_STATUSES = new Set<FindingStatus>(['open', 'accepted', 'fixed']);
const MAX_RISK_NOTE_LENGTH = 1000;

function serializeFinding(f: FindingRecord) {
  return {
    id: f.id,
    targetId: f.targetId,
    type: f.type,
    value: f.value,
    source: f.source,
    firstSeen: f.firstSeen.toISOString(),
    lastSeen: f.lastSeen.toISOString(),
    updatedAt: f.updatedAt.toISOString(),
    lastJobId: f.lastJobId,
    confidence: f.confidence,
    severity: f.severity,
    status: f.status,
    platform: f.platform,
    riskNote: f.riskNote,
  };
}

function serializeJob(job: JobRecord) {
  return {
    id: job.id,
    targetId: job.targetId,
    tool: job.tool,
    scanMode: job.scanMode,
    status: job.status,
    startedAt: job.startedAt?.toISOString() ?? null,
    finishedAt: job.finishedAt?.toISOString() ?? null,
    error: job.error,
    summary: job.summary,
    createdAt: job.createdAt.toISOString(),
  };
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
    initialSetupToken = null,
    sessionTtlHours = 12,
    allowedOrigin = null,
    storageMode = 'postgres',
    singleUserMode = false,
    singleUser,
    verificationProviders = defaultVerificationProviders,
    passiveDomainAuditor = runPassiveDomainAudit,
    now = () => new Date(),
  } = options;
  if (singleUserMode && !singleUser) {
    throw new Error('Gateway misconfiguration: singleUser must be provided when singleUserMode is enabled.');
  }
  const initialSetupTokenHash = initialSetupToken ? hashToken(initialSetupToken, hmacSecret) : null;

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
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // DB-backed login rate limiter (per IP+email AND global per email).
  async function checkLoginRateLimit(ip: string, email: string): Promise<boolean> {
    const ts = now();
    const ipEmailRes = await store.checkAndConsumeRateLimit(
      `login:ip_email:${ip}:${email}`,
      MAX_LOGIN_ATTEMPTS_PER_WINDOW,
      LOGIN_WINDOW_MS,
      ts,
    );
    const emailRes = await store.checkAndConsumeRateLimit(
      `login:email:${email}`,
      MAX_LOGIN_ATTEMPTS_PER_EMAIL,
      LOGIN_WINDOW_MS,
      ts,
    );
    return ipEmailRes.allowed && emailRes.allowed;
  }

  async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    if (singleUserMode && singleUser) {
      req.user = singleUser;
      next();
      return;
    }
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
      if (singleUserMode && singleUser) {
        res.status(200).json({
          needsInitialSetup: false,
          setupTokenConfigured: false,
          singleUserMode: true,
          user: toPublicUser(singleUser),
          storageMode,
        });
        return;
      }
      const count = await store.countUsers();
      res.status(200).json({
        needsInitialSetup: count === 0,
        setupTokenConfigured: Boolean(initialSetupTokenHash),
        singleUserMode: false,
        storageMode,
      });
    } catch (err) {
      next(err);
    }
  });

  app.post('/auth/setup', async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (singleUserMode) {
        res.status(409).json({ error: 'Initial setup is disabled in local single-owner mode.' });
        return;
      }
      const emailRaw = req.body?.email;
      const passwordRaw = req.body?.password;
      const setupTokenRaw = req.body?.setupToken;
      if (typeof emailRaw !== 'string' || typeof passwordRaw !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }

      const existingUsers = await store.countUsers();
      if (existingUsers > 0) {
        res.status(409).json({ error: 'Initial setup has already been completed.' });
        return;
      }
      if (!initialSetupTokenHash) {
        res.status(503).json({
          error: 'Initial setup is disabled: set INITIAL_SETUP_TOKEN in .env before claiming the admin account.',
        });
        return;
      }
      const candidateToken = typeof setupTokenRaw === 'string' ? setupTokenRaw.trim() : '';
      if (!candidateToken || !verifyTokenHash(candidateToken, initialSetupTokenHash, hmacSecret)) {
        await store.appendAuditLog({
          userId: null,
          action: 'auth.initial_setup_denied',
          targetId: null,
          detail: 'invalid_setup_token',
        });
        res.status(403).json({ error: 'Invalid or missing one-time setup token.' });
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
      if (singleUserMode) {
        res.status(409).json({ error: 'Login is disabled in local single-owner mode.' });
        return;
      }
      const emailRaw = req.body?.email;
      const passwordRaw = req.body?.password;
      if (typeof emailRaw !== 'string' || typeof passwordRaw !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }
      const email = emailRaw.trim().toLowerCase();
      const ip = req.ip || 'unknown';
      if (!(await checkLoginRateLimit(ip, email))) {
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
      await store.resetRateLimit(`login:ip_email:${ip}:${email}`);
      await store.resetRateLimit(`login:email:${email}`);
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
      if (singleUserMode) {
        res.status(204).end();
        return;
      }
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
    res.status(200).json({ user: toPublicUser(req.user!), singleUserMode });
  });

  // Admin-only user creation (keeps self-hosted instance closed to public signup).
  app.post('/auth/users', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      if (singleUserMode) {
        res.status(409).json({ error: 'Multi-user management is disabled in local single-owner mode.' });
        return;
      }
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
        detail: `type:${target.type}`,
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
      const oneHourAgo = new Date(ts.getTime() - 60 * 60 * 1000);
      const recent = await store.listRecentChallenges(target.id, oneHourAgo);
      if (recent.length > 0) {
        const latestMs = recent[0].createdAt.getTime();
        if (ts.getTime() - latestMs < CHALLENGE_RESEND_COOLDOWN_MS) {
          res.status(429).json({
            error: 'Please wait 60 seconds before requesting another verification challenge.',
          });
          return;
        }
        if (recent.length >= MAX_CHALLENGES_PER_HOUR) {
          res.status(429).json({
            error: 'Maximum verification challenges per hour reached for this target. Try again later.',
          });
          return;
        }
      }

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
        createdAt: ts,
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

      const targetType = target.type;
      await store.deleteTarget(target.id);
      await store.appendAuditLog({
        userId: req.user!.id,
        action: 'target.deleted',
        targetId: null,
        detail: `deleted_type:${targetType}`,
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
        if (mode === 'discovery') {
          const ts = now();
          const job = await store.createJob({
            targetId: target.id,
            tool: 'gateway_passive',
            scanMode: 'discovery',
            status: 'running',
            startedAt: ts,
          });
          try {
            const candidates = await passiveDomainAuditor(target.value);
            const finishedAt = now();
            const { findings, summary } = await store.upsertFindingsForScan(
              target.id,
              job.id,
              candidates.map((candidate) => ({
                type: candidate.type,
                value: candidate.value,
                source: candidate.source,
                confidence: candidate.confidence,
                severity: candidate.severity,
                status: candidate.status,
                platform: candidate.platform,
              })),
              finishedAt,
              ['gateway:passive_dns', 'gateway:passive_tls', 'gateway:passive_http'],
            );
            await store.completeJob(job.id, finishedAt, summary);
            await store.appendAuditLog({
              userId: req.user!.id,
              action: 'scan.passive_domain_completed',
              targetId: target.id,
              detail: `total:${summary.totalCount}:new:${summary.newCount}:persisted:${summary.persistedCount}:resolved:${summary.resolvedCount}`,
            });
            res.status(200).json({
              jobId: job.id,
              mode: 'passive_dns_tls_http',
              summary,
              findingsCount: findings.length,
              findings: findings.map(serializeFinding),
              note: 'Ran built-in passive DNS, DKIM/BIMI, DNSSEC, wildcard, TLS, HTTP headers/CSP, cookie-flag, and security.txt checks. Deep subdomain/vuln scanning awaits pinned open-asm spec (Phase 3).',
            });
            return;
          } catch (scanErr) {
            const errMsg = scanErr instanceof Error ? scanErr.message.slice(0, 400) : 'Passive scan failed.';
            await store.failJob(job.id, now(), errMsg);
            await store.appendAuditLog({
              userId: req.user!.id,
              action: 'scan.passive_domain_failed',
              targetId: target.id,
              detail: 'passive_audit_error',
            });
            throw scanErr;
          }
        }
      }

      // External upstream tool adapters (open-asm vulnerability scan & user-scanner)
      // remain intentionally withheld until pinned source and API specs are supplied.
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

  app.get('/targets/:id/scans', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: false,
        actionOnDenied: 'scans.read_denied',
      });
      if (!target) return;

      const jobs = await store.listJobsByTarget(target.id);
      res.status(200).json({
        targetId: target.id,
        scans: jobs.map(serializeJob),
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
        scan: serializeJob(job),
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
        findings: findings.map(serializeFinding),
      });
    } catch (err) {
      next(err);
    }
  });

  app.patch(
    '/targets/:id/findings/:findingId',
    requireAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const target = await loadOwnedTarget(req, res, {
          requireVerified: true,
          actionOnDenied: 'finding.triage_denied',
        });
        if (!target) return;

        const findingId = String(req.params.findingId ?? '');
        if (!UUID_REGEX.test(findingId)) {
          res.status(400).json({ error: 'Invalid finding identifier.' });
          return;
        }

        const existing = await store.findFindingById(target.id, findingId);
        if (!existing) {
          res.status(404).json({ error: 'Finding not found for this target.' });
          return;
        }

        const statusRaw = req.body?.status;
        const status: FindingStatus =
          statusRaw === undefined ? existing.status : (String(statusRaw) as FindingStatus);
        if (!TRIAGE_STATUSES.has(status)) {
          res.status(400).json({
            error: 'Status must be one of "open", "accepted", or "fixed".',
          });
          return;
        }

        let riskNote: string | null = existing.riskNote;
        if (req.body?.riskNote !== undefined) {
          if (req.body.riskNote === null) {
            riskNote = null;
          } else if (typeof req.body.riskNote === 'string') {
            const trimmed = req.body.riskNote.trim();
            if (trimmed.length > MAX_RISK_NOTE_LENGTH) {
              res.status(400).json({
                error: `Risk note must be ${MAX_RISK_NOTE_LENGTH} characters or fewer.`,
              });
              return;
            }
            riskNote = trimmed.length > 0 ? trimmed : null;
          } else {
            res.status(400).json({ error: 'Risk note must be a string or null.' });
            return;
          }
        }

        const updated = await store.updateFindingTriage(
          target.id,
          findingId,
          { status, riskNote },
          now(),
        );
        if (!updated) {
          res.status(404).json({ error: 'Finding not found for this target.' });
          return;
        }

        await store.appendAuditLog({
          userId: req.user!.id,
          action: 'finding.triaged',
          targetId: target.id,
          detail: `status:${updated.status}:note:${updated.riskNote ? 'present' : 'empty'}`,
        });

        res.status(200).json({ finding: serializeFinding(updated) });
      } catch (err) {
        next(err);
      }
    },
  );

  app.get('/targets/:id/graph', requireAuth, async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const target = await loadOwnedTarget(req, res, {
        requireVerified: true,
        actionOnDenied: 'graph.read_denied',
      });
      if (!target) return;

      const findings = await store.listFindingsByTarget(target.id);
      const graph = buildExposureGraph(toTargetView(target, now()), findings);
      res.status(200).json(graph);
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

      const ts = now();
      const findings = await store.listFindingsByTarget(target.id);
      const report = buildRankedReport(toTargetView(target, ts), findings, ts);

      if (String(req.query.format ?? '').toLowerCase() === 'markdown') {
        const md = renderReportMarkdown(report);
        const safeName = target.value.replaceAll(/[^a-z0-9._-]/gi, '_');
        res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="exposure-report-${safeName}.md"`);
        res.status(200).send(md);
        return;
      }

      res.status(200).json(report);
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
