import type { Pool } from 'pg';
import { generateId } from './crypto';
import type {
  AuditLogRecord,
  FindingRecord,
  JobRecord,
  SessionRecord,
  TargetRecord,
  TargetType,
  UserRecord,
  UserRole,
  VerificationChallengeRecord,
  VerificationMethod,
} from './types';
import { assertFindingAllowed } from './validation';

export interface CreateUserInput {
  email: string;
  passwordHash: string;
  role: UserRole;
}

export interface CreateSessionInput {
  userId: string;
  tokenHash: string;
  expiresAt: Date;
}

export interface CreateTargetInput {
  ownerId: string;
  type: TargetType;
  value: string;
  platform: string | null;
}

export interface CreateChallengeInput {
  targetId: string;
  method: VerificationMethod;
  tokenHash: string;
  recordName: string | null;
  maxAttempts: number;
  expiresAt: Date;
  createdAt?: Date;
}

export interface CreateAuditLogInput {
  userId: string | null;
  action: string;
  targetId: string | null;
  detail?: string | null;
}

export interface CreateFindingInput {
  targetId: string;
  type: string;
  value: string;
  source: string;
  confidence: FindingRecord['confidence'];
  severity: FindingRecord['severity'];
  status: FindingRecord['status'];
  platform?: string | null;
}

export interface GatewayStore {
  countUsers(): Promise<number>;
  createUser(input: CreateUserInput): Promise<UserRecord>;
  createFirstUserAsAdmin(input: Omit<CreateUserInput, 'role'>): Promise<UserRecord | null>;
  findUserByEmail(email: string): Promise<UserRecord | null>;
  findUserById(id: string): Promise<UserRecord | null>;

  createSession(input: CreateSessionInput): Promise<SessionRecord>;
  findActiveSessionByTokenHash(tokenHash: string, now: Date): Promise<{ session: SessionRecord; user: UserRecord } | null>;
  revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<void>;

  createTarget(input: CreateTargetInput): Promise<TargetRecord>;
  listTargetsByOwner(ownerId: string): Promise<TargetRecord[]>;
  findTargetById(id: string): Promise<TargetRecord | null>;
  markTargetVerified(targetId: string, verifiedAt: Date, expiresAt: Date): Promise<TargetRecord | null>;
  deleteTarget(targetId: string): Promise<boolean>;

  createChallenge(input: CreateChallengeInput): Promise<VerificationChallengeRecord>;
  findLatestActiveChallenge(targetId: string, now: Date): Promise<VerificationChallengeRecord | null>;
  listRecentChallenges(targetId: string, since: Date): Promise<VerificationChallengeRecord[]>;
  incrementChallengeAttempts(challengeId: string): Promise<number>;
  consumeChallenge(challengeId: string, consumedAt: Date): Promise<void>;

  findJobById(jobId: string): Promise<JobRecord | null>;
  listJobsByTarget(targetId: string): Promise<JobRecord[]>;
  listFindingsByTarget(targetId: string): Promise<FindingRecord[]>;
  insertFinding(input: CreateFindingInput): Promise<FindingRecord>;

  appendAuditLog(input: CreateAuditLogInput): Promise<AuditLogRecord>;
  listAuditLogs(options: { userId?: string; limit?: number }): Promise<AuditLogRecord[]>;
}

function toDate(value: Date | string | null | undefined): Date | null {
  if (!value) return null;
  return value instanceof Date ? value : new Date(value);
}

function mapUser(row: Record<string, unknown>): UserRecord {
  return {
    id: String(row.id),
    email: String(row.email),
    passwordHash: String(row.password_hash),
    role: String(row.role) as UserRole,
    createdAt: toDate(row.created_at as Date | string)!,
  };
}

function mapSession(row: Record<string, unknown>): SessionRecord {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    tokenHash: String(row.token_hash),
    expiresAt: toDate(row.expires_at as Date | string)!,
    revokedAt: toDate(row.revoked_at as Date | string | null),
    createdAt: toDate(row.created_at as Date | string)!,
  };
}

function mapTarget(row: Record<string, unknown>): TargetRecord {
  return {
    id: String(row.id),
    ownerId: String(row.owner_id),
    type: String(row.type) as TargetType,
    value: String(row.value),
    platform: row.platform === null || row.platform === undefined ? null : String(row.platform),
    verifiedAt: toDate(row.verified_at as Date | string | null),
    expiresAt: toDate(row.expires_at as Date | string | null),
    createdAt: toDate(row.created_at as Date | string)!,
  };
}

function mapChallenge(row: Record<string, unknown>): VerificationChallengeRecord {
  return {
    id: String(row.id),
    targetId: String(row.target_id),
    method: String(row.method) as VerificationMethod,
    tokenHash: String(row.token_hash),
    recordName: row.record_name === null || row.record_name === undefined ? null : String(row.record_name),
    attempts: Number(row.attempts),
    maxAttempts: Number(row.max_attempts),
    expiresAt: toDate(row.expires_at as Date | string)!,
    consumedAt: toDate(row.consumed_at as Date | string | null),
    createdAt: toDate(row.created_at as Date | string)!,
  };
}

function mapJob(row: Record<string, unknown>): JobRecord {
  return {
    id: String(row.id),
    targetId: String(row.target_id),
    tool: String(row.tool) as JobRecord['tool'],
    scanMode: String(row.scan_mode) as JobRecord['scanMode'],
    status: String(row.status) as JobRecord['status'],
    startedAt: toDate(row.started_at as Date | string | null),
    finishedAt: toDate(row.finished_at as Date | string | null),
    error: row.error === null || row.error === undefined ? null : String(row.error),
    createdAt: toDate(row.created_at as Date | string)!,
  };
}

function mapFinding(row: Record<string, unknown>): FindingRecord {
  return {
    id: String(row.id),
    targetId: String(row.target_id),
    type: String(row.type),
    value: String(row.value),
    source: String(row.source),
    firstSeen: toDate(row.first_seen as Date | string)!,
    lastSeen: toDate(row.last_seen as Date | string)!,
    confidence: String(row.confidence) as FindingRecord['confidence'],
    severity: String(row.severity) as FindingRecord['severity'],
    status: String(row.status) as FindingRecord['status'],
    platform: row.platform === null || row.platform === undefined ? null : String(row.platform),
  };
}

function mapAudit(row: Record<string, unknown>): AuditLogRecord {
  return {
    id: String(row.id),
    userId: row.user_id === null || row.user_id === undefined ? null : String(row.user_id),
    action: String(row.action),
    targetId: row.target_id === null || row.target_id === undefined ? null : String(row.target_id),
    detail: row.detail === null || row.detail === undefined ? null : String(row.detail),
    at: toDate(row.at as Date | string)!,
  };
}

export class PostgresGatewayStore implements GatewayStore {
  constructor(private readonly pool: Pool) {}

  async countUsers(): Promise<number> {
    const res = await this.pool.query('SELECT COUNT(*)::int AS count FROM users');
    return Number(res.rows[0]?.count ?? 0);
  }

  async createUser(input: CreateUserInput): Promise<UserRecord> {
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO users (id, email, password_hash, role)
       VALUES ($1, $2, $3, $4)
       RETURNING id, email, password_hash, role, created_at`,
      [id, input.email.toLowerCase(), input.passwordHash, input.role],
    );
    return mapUser(res.rows[0]);
  }

  async createFirstUserAsAdmin(input: Omit<CreateUserInput, 'role'>): Promise<UserRecord | null> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Advisory lock guarantees atomic first-run admin bootstrap.
      await client.query('SELECT pg_advisory_xact_lock(724091523)');
      const countRes = await client.query('SELECT COUNT(*)::int AS count FROM users');
      if (Number(countRes.rows[0]?.count ?? 0) > 0) {
        await client.query('ROLLBACK');
        return null;
      }
      const id = generateId();
      const res = await client.query(
        `INSERT INTO users (id, email, password_hash, role)
         VALUES ($1, $2, $3, 'admin')
         RETURNING id, email, password_hash, role, created_at`,
        [id, input.email.toLowerCase(), input.passwordHash],
      );
      await client.query('COMMIT');
      return mapUser(res.rows[0]);
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      `SELECT id, email, password_hash, role, created_at
       FROM users WHERE lower(email) = lower($1)`,
      [email],
    );
    return res.rows[0] ? mapUser(res.rows[0]) : null;
  }

  async findUserById(id: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      `SELECT id, email, password_hash, role, created_at
       FROM users WHERE id = $1`,
      [id],
    );
    return res.rows[0] ? mapUser(res.rows[0]) : null;
  }

  async createSession(input: CreateSessionInput): Promise<SessionRecord> {
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO sessions (id, user_id, token_hash, expires_at)
       VALUES ($1, $2, $3, $4)
       RETURNING id, user_id, token_hash, expires_at, revoked_at, created_at`,
      [id, input.userId, input.tokenHash, input.expiresAt],
    );
    return mapSession(res.rows[0]);
  }

  async findActiveSessionByTokenHash(
    tokenHash: string,
    now: Date,
  ): Promise<{ session: SessionRecord; user: UserRecord } | null> {
    const res = await this.pool.query(
      `SELECT
         s.id AS s_id, s.user_id AS s_user_id, s.token_hash AS s_token_hash,
         s.expires_at AS s_expires_at, s.revoked_at AS s_revoked_at, s.created_at AS s_created_at,
         u.id AS u_id, u.email AS u_email, u.password_hash AS u_password_hash,
         u.role AS u_role, u.created_at AS u_created_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2`,
      [tokenHash, now],
    );
    if (!res.rows[0]) return null;
    const row = res.rows[0];
    return {
      session: {
        id: String(row.s_id),
        userId: String(row.s_user_id),
        tokenHash: String(row.s_token_hash),
        expiresAt: toDate(row.s_expires_at as Date | string)!,
        revokedAt: toDate(row.s_revoked_at as Date | string | null),
        createdAt: toDate(row.s_created_at as Date | string)!,
      },
      user: {
        id: String(row.u_id),
        email: String(row.u_email),
        passwordHash: String(row.u_password_hash),
        role: String(row.u_role) as UserRole,
        createdAt: toDate(row.u_created_at as Date | string)!,
      },
    };
  }

  async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<void> {
    await this.pool.query(
      `UPDATE sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL`,
      [tokenHash, now],
    );
  }

  async createTarget(input: CreateTargetInput): Promise<TargetRecord> {
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO targets (id, owner_id, type, value, platform)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, owner_id, type, value, platform, verified_at, expires_at, created_at`,
      [id, input.ownerId, input.type, input.value, input.platform],
    );
    return mapTarget(res.rows[0]);
  }

  async listTargetsByOwner(ownerId: string): Promise<TargetRecord[]> {
    const res = await this.pool.query(
      `SELECT id, owner_id, type, value, platform, verified_at, expires_at, created_at
       FROM targets WHERE owner_id = $1 ORDER BY created_at DESC`,
      [ownerId],
    );
    return res.rows.map(mapTarget);
  }

  async findTargetById(id: string): Promise<TargetRecord | null> {
    const res = await this.pool.query(
      `SELECT id, owner_id, type, value, platform, verified_at, expires_at, created_at
       FROM targets WHERE id = $1`,
      [id],
    );
    return res.rows[0] ? mapTarget(res.rows[0]) : null;
  }

  async markTargetVerified(targetId: string, verifiedAt: Date, expiresAt: Date): Promise<TargetRecord | null> {
    const res = await this.pool.query(
      `UPDATE targets
       SET verified_at = $2, expires_at = $3
       WHERE id = $1
       RETURNING id, owner_id, type, value, platform, verified_at, expires_at, created_at`,
      [targetId, verifiedAt, expiresAt],
    );
    return res.rows[0] ? mapTarget(res.rows[0]) : null;
  }

  async deleteTarget(targetId: string): Promise<boolean> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM verification_challenges WHERE target_id = $1', [targetId]);
      await client.query('DELETE FROM findings WHERE target_id = $1', [targetId]);
      await client.query('DELETE FROM jobs WHERE target_id = $1', [targetId]);
      const del = await client.query('DELETE FROM targets WHERE id = $1', [targetId]);
      await client.query('COMMIT');
      return (del.rowCount ?? 0) > 0;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async createChallenge(input: CreateChallengeInput): Promise<VerificationChallengeRecord> {
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO verification_challenges (id, target_id, method, token_hash, record_name, max_attempts, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8::timestamptz, NOW()))
       RETURNING id, target_id, method, token_hash, record_name, attempts, max_attempts, expires_at, consumed_at, created_at`,
      [
        id,
        input.targetId,
        input.method,
        input.tokenHash,
        input.recordName,
        input.maxAttempts,
        input.expiresAt,
        input.createdAt ?? null,
      ],
    );
    return mapChallenge(res.rows[0]);
  }

  async findLatestActiveChallenge(
    targetId: string,
    now: Date,
  ): Promise<VerificationChallengeRecord | null> {
    const res = await this.pool.query(
      `SELECT id, target_id, method, token_hash, record_name, attempts, max_attempts, expires_at, consumed_at, created_at
       FROM verification_challenges
       WHERE target_id = $1 AND consumed_at IS NULL AND expires_at > $2
       ORDER BY created_at DESC
       LIMIT 1`,
      [targetId, now],
    );
    return res.rows[0] ? mapChallenge(res.rows[0]) : null;
  }

  async listRecentChallenges(targetId: string, since: Date): Promise<VerificationChallengeRecord[]> {
    const res = await this.pool.query(
      `SELECT id, target_id, method, token_hash, record_name, attempts, max_attempts, expires_at, consumed_at, created_at
       FROM verification_challenges
       WHERE target_id = $1 AND created_at >= $2
       ORDER BY created_at DESC`,
      [targetId, since],
    );
    return res.rows.map(mapChallenge);
  }

  async incrementChallengeAttempts(challengeId: string): Promise<number> {
    const res = await this.pool.query(
      `UPDATE verification_challenges
       SET attempts = attempts + 1
       WHERE id = $1
       RETURNING attempts`,
      [challengeId],
    );
    return Number(res.rows[0]?.attempts ?? 0);
  }

  async consumeChallenge(challengeId: string, consumedAt: Date): Promise<void> {
    await this.pool.query(
      `UPDATE verification_challenges SET consumed_at = $2 WHERE id = $1`,
      [challengeId, consumedAt],
    );
  }

  async findJobById(jobId: string): Promise<JobRecord | null> {
    const res = await this.pool.query(
      `SELECT id, target_id, tool, scan_mode, status, started_at, finished_at, error, created_at
       FROM jobs WHERE id = $1`,
      [jobId],
    );
    return res.rows[0] ? mapJob(res.rows[0]) : null;
  }

  async listJobsByTarget(targetId: string): Promise<JobRecord[]> {
    const res = await this.pool.query(
      `SELECT id, target_id, tool, scan_mode, status, started_at, finished_at, error, created_at
       FROM jobs WHERE target_id = $1 ORDER BY created_at DESC`,
      [targetId],
    );
    return res.rows.map(mapJob);
  }

  async listFindingsByTarget(targetId: string): Promise<FindingRecord[]> {
    const res = await this.pool.query(
      `SELECT id, target_id, type, value, source, first_seen, last_seen, confidence, severity, status, platform
       FROM findings WHERE target_id = $1 ORDER BY last_seen DESC`,
      [targetId],
    );
    return res.rows.map(mapFinding);
  }

  async insertFinding(input: CreateFindingInput): Promise<FindingRecord> {
    assertFindingAllowed(input.type);
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO findings (id, target_id, type, value, source, confidence, severity, status, platform)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, target_id, type, value, source, first_seen, last_seen, confidence, severity, status, platform`,
      [
        id,
        input.targetId,
        input.type,
        input.value,
        input.source,
        input.confidence,
        input.severity,
        input.status,
        input.platform ?? null,
      ],
    );
    return mapFinding(res.rows[0]);
  }

  async appendAuditLog(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    const id = generateId();
    const res = await this.pool.query(
      `INSERT INTO audit_log (id, user_id, action, target_id, detail)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, user_id, action, target_id, detail, at`,
      [id, input.userId, input.action, input.targetId, input.detail ?? null],
    );
    return mapAudit(res.rows[0]);
  }

  async listAuditLogs(options: { userId?: string; limit?: number }): Promise<AuditLogRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
    if (options.userId) {
      const res = await this.pool.query(
        `SELECT id, user_id, action, target_id, detail, at
         FROM audit_log WHERE user_id = $1 ORDER BY at DESC LIMIT $2`,
        [options.userId, limit],
      );
      return res.rows.map(mapAudit);
    }
    const res = await this.pool.query(
      `SELECT id, user_id, action, target_id, detail, at
       FROM audit_log ORDER BY at DESC LIMIT $1`,
      [limit],
    );
    return res.rows.map(mapAudit);
  }
}

/**
 * In-memory implementation strictly for automated unit/HTTP tests in environments
 * without PostgreSQL/Docker. Production server.ts ONLY uses PostgresGatewayStore.
 */
export class MemoryGatewayStore implements GatewayStore {
  public readonly users = new Map<string, UserRecord>();
  public readonly sessions = new Map<string, SessionRecord>();
  public readonly targets = new Map<string, TargetRecord>();
  public readonly challenges = new Map<string, VerificationChallengeRecord>();
  public readonly jobs = new Map<string, JobRecord>();
  public readonly findings = new Map<string, FindingRecord>();
  public readonly auditLog: AuditLogRecord[] = [];

  async countUsers(): Promise<number> {
    return this.users.size;
  }

  async createUser(input: CreateUserInput): Promise<UserRecord> {
    const lower = input.email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email.toLowerCase() === lower) {
        const err = new Error('User email already exists') as Error & { code?: string };
        err.code = '23505';
        throw err;
      }
    }
    const record: UserRecord = {
      id: generateId(),
      email: lower,
      passwordHash: input.passwordHash,
      role: input.role,
      createdAt: new Date(),
    };
    this.users.set(record.id, record);
    return record;
  }

  async createFirstUserAsAdmin(input: Omit<CreateUserInput, 'role'>): Promise<UserRecord | null> {
    if (this.users.size > 0) {
      return null;
    }
    return this.createUser({ ...input, role: 'admin' });
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const lower = email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email.toLowerCase() === lower) return u;
    }
    return null;
  }

  async findUserById(id: string): Promise<UserRecord | null> {
    return this.users.get(id) ?? null;
  }

  async createSession(input: CreateSessionInput): Promise<SessionRecord> {
    const record: SessionRecord = {
      id: generateId(),
      userId: input.userId,
      tokenHash: input.tokenHash,
      expiresAt: input.expiresAt,
      revokedAt: null,
      createdAt: new Date(),
    };
    this.sessions.set(record.id, record);
    return record;
  }

  async findActiveSessionByTokenHash(
    tokenHash: string,
    now: Date,
  ): Promise<{ session: SessionRecord; user: UserRecord } | null> {
    for (const session of this.sessions.values()) {
      if (session.tokenHash === tokenHash && !session.revokedAt && session.expiresAt.getTime() > now.getTime()) {
        const user = this.users.get(session.userId);
        if (!user) return null;
        return { session, user };
      }
    }
    return null;
  }

  async revokeSessionByTokenHash(tokenHash: string, now: Date): Promise<void> {
    for (const session of this.sessions.values()) {
      if (session.tokenHash === tokenHash && !session.revokedAt) {
        session.revokedAt = now;
      }
    }
  }

  async createTarget(input: CreateTargetInput): Promise<TargetRecord> {
    const key = `${input.ownerId}:${input.type}:${input.value.toLowerCase()}:${(input.platform ?? '').toLowerCase()}`;
    for (const t of this.targets.values()) {
      const existingKey = `${t.ownerId}:${t.type}:${t.value.toLowerCase()}:${(t.platform ?? '').toLowerCase()}`;
      if (existingKey === key) {
        const err = new Error('Target already exists') as Error & { code?: string };
        err.code = '23505';
        throw err;
      }
    }
    const record: TargetRecord = {
      id: generateId(),
      ownerId: input.ownerId,
      type: input.type,
      value: input.value,
      platform: input.platform,
      verifiedAt: null,
      expiresAt: null,
      createdAt: new Date(),
    };
    this.targets.set(record.id, record);
    return record;
  }

  async listTargetsByOwner(ownerId: string): Promise<TargetRecord[]> {
    return Array.from(this.targets.values())
      .filter((t) => t.ownerId === ownerId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  async findTargetById(id: string): Promise<TargetRecord | null> {
    return this.targets.get(id) ?? null;
  }

  async markTargetVerified(targetId: string, verifiedAt: Date, expiresAt: Date): Promise<TargetRecord | null> {
    const target = this.targets.get(targetId);
    if (!target) return null;
    target.verifiedAt = verifiedAt;
    target.expiresAt = expiresAt;
    return target;
  }

  async deleteTarget(targetId: string): Promise<boolean> {
    if (!this.targets.has(targetId)) return false;
    for (const [id, c] of this.challenges.entries()) {
      if (c.targetId === targetId) this.challenges.delete(id);
    }
    for (const [id, f] of this.findings.entries()) {
      if (f.targetId === targetId) this.findings.delete(id);
    }
    for (const [id, j] of this.jobs.entries()) {
      if (j.targetId === targetId) this.jobs.delete(id);
    }
    for (const entry of this.auditLog) {
      if (entry.targetId === targetId) entry.targetId = null;
    }
    return this.targets.delete(targetId);
  }

  async createChallenge(input: CreateChallengeInput): Promise<VerificationChallengeRecord> {
    const record: VerificationChallengeRecord = {
      id: generateId(),
      targetId: input.targetId,
      method: input.method,
      tokenHash: input.tokenHash,
      recordName: input.recordName,
      attempts: 0,
      maxAttempts: input.maxAttempts,
      expiresAt: input.expiresAt,
      consumedAt: null,
      createdAt: input.createdAt ?? new Date(),
    };
    this.challenges.set(record.id, record);
    return record;
  }

  async findLatestActiveChallenge(
    targetId: string,
    now: Date,
  ): Promise<VerificationChallengeRecord | null> {
    const active = Array.from(this.challenges.values())
      .filter((c) => c.targetId === targetId && !c.consumedAt && c.expiresAt.getTime() > now.getTime())
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
    return active[0] ?? null;
  }

  async listRecentChallenges(targetId: string, since: Date): Promise<VerificationChallengeRecord[]> {
    return Array.from(this.challenges.values())
      .filter((c) => c.targetId === targetId && c.createdAt.getTime() >= since.getTime())
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  async incrementChallengeAttempts(challengeId: string): Promise<number> {
    const challenge = this.challenges.get(challengeId);
    if (!challenge) return 0;
    challenge.attempts += 1;
    return challenge.attempts;
  }

  async consumeChallenge(challengeId: string, consumedAt: Date): Promise<void> {
    const challenge = this.challenges.get(challengeId);
    if (challenge) {
      challenge.consumedAt = consumedAt;
    }
  }

  async findJobById(jobId: string): Promise<JobRecord | null> {
    return this.jobs.get(jobId) ?? null;
  }

  async listJobsByTarget(targetId: string): Promise<JobRecord[]> {
    return Array.from(this.jobs.values())
      .filter((j) => j.targetId === targetId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  async listFindingsByTarget(targetId: string): Promise<FindingRecord[]> {
    return Array.from(this.findings.values())
      .filter((f) => f.targetId === targetId)
      .sort((a, b) => b.lastSeen.getTime() - a.lastSeen.getTime());
  }

  async insertFinding(input: CreateFindingInput): Promise<FindingRecord> {
    assertFindingAllowed(input.type);
    const now = new Date();
    const record: FindingRecord = {
      id: generateId(),
      targetId: input.targetId,
      type: input.type,
      value: input.value,
      source: input.source,
      firstSeen: now,
      lastSeen: now,
      confidence: input.confidence,
      severity: input.severity,
      status: input.status,
      platform: input.platform ?? null,
    };
    this.findings.set(record.id, record);
    return record;
  }

  async appendAuditLog(input: CreateAuditLogInput): Promise<AuditLogRecord> {
    const record: AuditLogRecord = {
      id: generateId(),
      userId: input.userId,
      action: input.action,
      targetId: input.targetId,
      detail: input.detail ?? null,
      at: new Date(),
    };
    this.auditLog.push(record);
    return record;
  }

  async listAuditLogs(options: { userId?: string; limit?: number }): Promise<AuditLogRecord[]> {
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
    const filtered = options.userId
      ? this.auditLog.filter((e) => e.userId === options.userId)
      : this.auditLog;
    return filtered.slice().reverse().slice(0, limit);
  }
}
