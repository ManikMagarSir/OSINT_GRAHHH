import fs from 'node:fs';
import path from 'node:path';
import {
  MemoryGatewayStore,
  type CreateAuditLogInput,
  type CreateChallengeInput,
  type CreateFindingInput,
  type CreateSessionInput,
  type CreateTargetInput,
  type CreateUserInput,
} from './store';
import type {
  AuditLogRecord,
  FindingRecord,
  JobRecord,
  SessionRecord,
  TargetRecord,
  UserRecord,
  VerificationChallengeRecord,
} from './types';

interface SerializedState {
  users: UserRecord[];
  sessions: SessionRecord[];
  targets: TargetRecord[];
  challenges: VerificationChallengeRecord[];
  jobs: JobRecord[];
  findings: FindingRecord[];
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
    if (!fs.existsSync(this.filePath)) {
      return;
    }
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
          createdAt: reviveDate(j.createdAt),
        });
      }
      for (const f of parsed.findings ?? []) {
        this.findings.set(f.id, {
          ...f,
          firstSeen: reviveDate(f.firstSeen),
          lastSeen: reviveDate(f.lastSeen),
        });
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
      auditLog: this.auditLog,
    };
    const tmpPath = `${this.filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
  }

  override async createUser(input: CreateUserInput): Promise<UserRecord> {
    const record = await super.createUser(input);
    this.persist();
    return record;
  }

  override async createFirstUserAsAdmin(input: Omit<CreateUserInput, 'role'>): Promise<UserRecord | null> {
    const record = await super.createFirstUserAsAdmin(input);
    if (record) this.persist();
    return record;
  }

  override async createSession(input: CreateSessionInput): Promise<SessionRecord> {
    const record = await super.createSession(input);
    this.persist();
    return record;
  }

  override async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<void> {
    await super.revokeSessionByTokenHash(tokenHash, now);
    this.persist();
  }

  override async createTarget(input: CreateTargetInput): Promise<TargetRecord> {
    const record = await super.createTarget(input);
    this.persist();
    return record;
  }

  override async markTargetVerified(targetId: string, verifiedAt: Date, expiresAt: Date): Promise<TargetRecord | null> {
    const record = await super.markTargetVerified(targetId, verifiedAt, expiresAt);
    if (record) this.persist();
    return record;
  }

  override async deleteTarget(targetId: string): Promise<boolean> {
    const deleted = await super.deleteTarget(targetId);
    if (deleted) this.persist();
    return deleted;
  }

  override async createChallenge(input: CreateChallengeInput): Promise<VerificationChallengeRecord> {
    const record = await super.createChallenge(input);
    this.persist();
    return record;
  }

  override async incrementChallengeAttempts(challengeId: string): Promise<number> {
    const attempts = await super.incrementChallengeAttempts(challengeId);
    this.persist();
    return attempts;
  }

  override async consumeChallenge(challengeId: string, consumedAt: Date): Promise<void> {
    await super.consumeChallenge(challengeId, consumedAt);
    this.persist();
  }

  override async insertFinding(input: CreateFindingInput): Promise<FindingRecord> {
    const record = await super.insertFinding(input);
    this.persist();
    return record;
  }

  override async appendAuditLog(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    const record = await super.appendAuditLog(input);
    this.persist();
    return record;
  }
}
