export type UserRole = 'owner' | 'admin';

export type TargetType = 'domain' | 'email' | 'username';

export type VerificationMethod = 'dns_txt' | 'email_otp' | 'profile_bio';

export type ScanTool = 'gateway_passive' | 'open_asm' | 'user_scanner';

export type ScanMode = 'discovery' | 'vulnerability' | 'identity';

export type JobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export type FindingConfidence =
  | 'verified'
  | 'high'
  | 'medium'
  | 'low'
  | 'unconfirmed'
  | 'unknown';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingStatus = 'open' | 'accepted' | 'fixed' | 'unknown' | 'unconfirmed';

export interface ScanSummary {
  totalCount: number;
  newCount: number;
  persistedCount: number;
  resolvedCount: number;
}

export interface RateLimitResult {
  allowed: boolean;
  count: number;
  resetAt: Date;
}

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string;
  role: UserRole;
  createdAt: Date;
}

export interface PublicUser {
  id: string;
  email: string;
  role: UserRole;
  createdAt: string;
}

export interface SessionRecord {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  revokedAt: Date | null;
  createdAt: Date;
}

export interface TargetRecord {
  id: string;
  ownerId: string;
  type: TargetType;
  value: string;
  platform: string | null;
  verifiedAt: Date | null;
  expiresAt: Date | null;
  createdAt: Date;
}

export interface VerificationChallengeRecord {
  id: string;
  targetId: string;
  method: VerificationMethod;
  tokenHash: string;
  recordName: string | null;
  attempts: number;
  maxAttempts: number;
  expiresAt: Date;
  consumedAt: Date | null;
  createdAt: Date;
}

export interface JobRecord {
  id: string;
  targetId: string;
  tool: ScanTool;
  scanMode: ScanMode;
  status: JobStatus;
  startedAt: Date | null;
  finishedAt: Date | null;
  error: string | null;
  summary: ScanSummary | null;
  createdAt: Date;
}

export interface FindingRecord {
  id: string;
  targetId: string;
  type: string;
  value: string;
  source: string;
  firstSeen: Date;
  lastSeen: Date;
  confidence: FindingConfidence;
  severity: FindingSeverity;
  status: FindingStatus;
  platform: string | null;
  riskNote: string | null;
  updatedAt: Date;
  lastJobId: string | null;
}

export interface AuditLogRecord {
  id: string;
  userId: string | null;
  action: string;
  targetId: string | null;
  detail: string | null;
  at: Date;
}

export interface VerificationStatus {
  isVerified: boolean;
  isExpired: boolean;
  status: 'unverified' | 'verified' | 'expired';
  verifiedAt: string | null;
  expiresAt: string | null;
}

export interface TargetView {
  id: string;
  ownerId: string;
  type: TargetType;
  value: string;
  platform: string | null;
  verification: VerificationStatus;
  createdAt: string;
}
