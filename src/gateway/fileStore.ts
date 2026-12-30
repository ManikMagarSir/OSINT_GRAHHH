import fs from 'node:fs';
import path from 'node:path';
import {
  MemoryGatewayStore,
  type CreateAuditLogInput,
  type CreateChallengeInput,
  type CreateFindingInput,
  type CreateJobInput,
  type CreateSessionInput,
  type CreateTargetInput,
  type CreateUserInput,
  type UpdateFindingTriageInput,
} from './store';
import type {
  AuditLogRecord,
  FindingRecord,
  JobRecord,
  RateLimitResult,
  ScanSummary,
  SessionRecord,
  TargetRecord,
  UserRecord,
  VerificationChallengeRecord,
} from './types';

interface SerializedRateLimit {
  key: string;
  count: number;
  resetAt: string;
}

interface SerializedState {
  users: UserRecord[];
  sessions: SessionRecord[];
  targets: TargetRecord[];
  challenges: VerificationChallengeRecord[];
  jobs: JobRecord[];
  findings: FindingRecord[];
  rateLimits: SerializedRateLimit[];
  auditLog: AuditLogRecord[];
}

function reviveDate(v: unknown): Date {
  return v instanceof Date ? v : new Date(String(v));
}

function reviveOptionalDate(v: unknown): Date | null {
  if (v === null || v === undefined) return null;
  return reviveDate(v);
}

/**
 * Durable JSON file store STRICTLY for local non-production dev/preview when
 * DATABASE_URL (PostgreSQL) is not configured.
 * Production server.ts ONLY uses PostgresGatewayStore.
 */
export class LocalFileGatewayStore extends MemoryGatewayStore {
  private readonly filePath: string;

  constructor(filePath: string = path.resolve('.data/gateway-dev.json')) {
    super();
    this.filePath = path.resolve(filePath);
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<SerializedState>;
      for (const u of parsed.users ?? []) {
        this.users.set(u.id, { ...u, createdAt: reviveDate(u.createdAt) });
      }
      for (const s of parsed.sessions ?? []) {
        this.sessions.set(s.id, {
          ...s,
          expiresAt: reviveDate(s.expiresAt),
          revokedAt: reviveOptionalDate(s.revokedAt),
          createdAt: reviveDate(s.createdAt),
        });
      }
      for (const t of parsed.targets ?? []) {
        this.targets.set(t.id, {
          ...t,
          verifiedAt: reviveOptionalDate(t.verifiedAt),
          expiresAt: reviveOptionalDate(t.expiresAt),
          createdAt: reviveDate(t.createdAt),
        });
      }
      for (const c of parsed.challenges ?? []) {
        this.challenges.set(c.id, {
          ...c,
          expiresAt: reviveDate(c.expiresAt),
          consumedAt: reviveOptionalDate(c.consumedAt),
          createdAt: reviveDate(c.createdAt),
        });
      }
      for (const j of parsed.jobs ?? []) {
        this.jobs.set(j.id, {
          ...j,
          startedAt: reviveOptionalDate(j.startedAt),
          finishedAt: reviveOptionalDate(j.finishedAt),
          summary: j.summary ?? null,
          createdAt: reviveDate(j.createdAt),
        });
      }
      for (const f of parsed.findings ?? []) {
        const lastSeen = reviveDate(f.lastSeen);
        this.findings.set(f.id, {
          ...f,
          firstSeen: reviveDate(f.firstSeen),
          lastSeen,
          riskNote: f.riskNote ?? null,
          updatedAt: reviveOptionalDate(f.updatedAt) ?? lastSeen,
          lastJobId: f.lastJobId ?? null,
        });
      }
      for (const rl of parsed.rateLimits ?? []) {
        this.rateLimits.set(rl.key, { count: rl.count, resetAt: reviveDate(rl.resetAt) });
      }
      for (const e of parsed.auditLog ?? []) {
        this.auditLog.push({ ...e, at: reviveDate(e.at) });
      }
    } catch (err) {
      console.error('Failed to load local dev store:', err instanceof Error ? err.message : err);
    }
  }

  private persist(): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const data: SerializedState = {
      users: Array.from(this.users.values()),
      sessions: Array.from(this.sessions.values()),
      targets: Array.from(this.targets.values()),
      challenges: Array.from(this.challenges.values()),
      jobs: Array.from(this.jobs.values()),
      findings: Array.from(this.findings.values()),
      rateLimits: Array.from(this.rateLimits.entries()).map(([key, v]) => ({
        key,
        count: v.count,
        resetAt: v.resetAt.toISOString(),
      })),
      auditLog: this.auditLog,
    };
    const tmpPath = `${this.filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
  }

  override async createUser(input: CreateUserInput): Promise<UserRecord> {
    const r = await super.createUser(input);
    this.persist();
    return r;
  }
  override async createFirstUserAsAdmin(input: Omit<CreateUserInput, 'role'>): Promise<UserRecord | null> {
    const r = await super.createFirstUserAsAdmin(input);
    if (r) this.persist();
    return r;
  }
  override async ensureLocalOwner(email: string, passwordHash: string): Promise<UserRecord> {
    const r = await super.ensureLocalOwner(email, passwordHash);
    this.persist();
    return r;
  }
  override async createSession(input: CreateSessionInput): Promise<SessionRecord> {
    const r = await super.createSession(input);
    this.persist();
    return r;
  }
  override async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<void> {
    await super.revokeSessionByTokenHash(tokenHash, now);
    this.persist();
  }
  override async createTarget(input: CreateTargetInput): Promise<TargetRecord> {
    const r = await super.createTarget(input);
    this.persist();
    return r;
  }
  override async markTargetVerified(targetId: string, verifiedAt: Date, expiresAt: Date): Promise<TargetRecord | null> {
    const r = await super.markTargetVerified(targetId, verifiedAt, expiresAt);
    if (r) this.persist();
    return r;
  }
  override async deleteTarget(targetId: string): Promise<boolean> {
    const d = await super.deleteTarget(targetId);
    if (d) this.persist();
    return d;
  }
  override async createChallenge(input: CreateChallengeInput): Promise<VerificationChallengeRecord> {
    const r = await super.createChallenge(input);
    this.persist();
    return r;
  }
  override async incrementChallengeAttempts(challengeId: string): Promise<number> {
    const a = await super.incrementChallengeAttempts(challengeId);
    this.persist();
    return a;
  }
  override async consumeChallenge(challengeId: string, consumedAt: Date): Promise<void> {
    await super.consumeChallenge(challengeId, consumedAt);
    this.persist();
  }
  override async createJob(input: CreateJobInput): Promise<JobRecord> {
    const r = await super.createJob(input);
    this.persist();
    return r;
  }
  override async completeJob(jobId: string, finishedAt: Date, summary: ScanSummary): Promise<JobRecord | null> {
    const r = await super.completeJob(jobId, finishedAt, summary);
    if (r) this.persist();
    return r;
  }
  override async failJob(jobId: string, finishedAt: Date, error: string): Promise<JobRecord | null> {
    const r = await super.failJob(jobId, finishedAt, error);
    if (r) this.persist();
    return r;
  }
  override async insertFinding(input: CreateFindingInput): Promise<FindingRecord> {
    const r = await super.insertFinding(input);
    this.persist();
    return r;
  }
  override async upsertFindingsForScan(
    targetId: string,
    jobId: string,
    candidates: Array<Omit<CreateFindingInput, 'targetId' | 'lastJobId'>>,
    now: Date,
    coveredSources?: string[],
  ): Promise<{ findings: FindingRecord[]; summary: ScanSummary }> {
    const r = await super.upsertFindingsForScan(targetId, jobId, candidates, now, coveredSources);
    this.persist();
    return r;
  }
  override async updateFindingTriage(
    targetId: string,
    findingId: string,
    input: UpdateFindingTriageInput,
    now: Date,
  ): Promise<FindingRecord | null> {
    const r = await super.updateFindingTriage(targetId, findingId, input, now);
    if (r) this.persist();
    return r;
  }
  override async checkAndConsumeRateLimit(
    key: string,
    maxAttempts: number,
    windowMs: number,
    now: Date,
  ): Promise<RateLimitResult> {
    const r = await super.checkAndConsumeRateLimit(key, maxAttempts, windowMs, now);
    this.persist();
    return r;
  }
  override async resetRateLimit(key: string): Promise<void> {
    await super.resetRateLimit(key);
    this.persist();
  }
  override async appendAuditLog(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    const r = await super.appendAuditLog(input);
    this.persist();
    return r;
  }
}
