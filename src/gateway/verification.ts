import dns from 'node:dns/promises';
import { generateNumericOtp, generateOpaqueToken, hashToken, verifyTokenHash } from './crypto';
import type { TargetRecord, VerificationMethod, VerificationStatus } from './types';

export const VERIFICATION_TTL_DAYS = 30;
export const VERIFICATION_TTL_MS = VERIFICATION_TTL_DAYS * 24 * 60 * 60 * 1000;
export const CHALLENGE_TTL_MS = 15 * 60 * 1000; // 15 minutes for email OTP / token confirmation
export const DNS_TXT_PREFIX = 'exposure-audit-verify=';
export const DNS_RECORD_LABEL = '_exposure-audit';

export function getVerificationMethodForTarget(type: TargetRecord['type']): VerificationMethod {
  if (type === 'domain') return 'dns_txt';
  if (type === 'email') return 'email_otp';
  return 'profile_bio';
}

export function getDnsRecordName(domain: string): string {
  return `${DNS_RECORD_LABEL}.${domain}`;
}

export function computeVerificationStatus(
  target: Pick<TargetRecord, 'verifiedAt' | 'expiresAt'>,
  now: Date = new Date(),
): VerificationStatus {
  if (!target.verifiedAt || !target.expiresAt) {
    return {
      isVerified: false,
      isExpired: false,
      status: 'unverified',
      verifiedAt: null,
      expiresAt: null,
    };
  }
  const expired = target.expiresAt.getTime() <= now.getTime();
  return {
    isVerified: !expired,
    isExpired: expired,
    status: expired ? 'expired' : 'verified',
    verifiedAt: target.verifiedAt.toISOString(),
    expiresAt: target.expiresAt.toISOString(),
  };
}

export function isTargetCurrentlyVerified(
  target: Pick<TargetRecord, 'verifiedAt' | 'expiresAt'>,
  now: Date = new Date(),
): boolean {
  return computeVerificationStatus(target, now).isVerified;
}

export interface GeneratedChallenge {
  method: VerificationMethod;
  plaintextToken: string;
  tokenHash: string;
  recordName: string | null;
  expiresAt: Date;
  instructions: string;
}

export function buildChallenge(
  target: TargetRecord,
  hmacSecret: string,
  now: Date = new Date(),
): GeneratedChallenge {
  const method = getVerificationMethodForTarget(target.type);
  const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_MS);

  if (method === 'dns_txt') {
    const token = generateOpaqueToken(24);
    const value = `${DNS_TXT_PREFIX}${token}`;
    const recordName = getDnsRecordName(target.value);
    return {
      method,
      plaintextToken: value,
      tokenHash: hashToken(value, hmacSecret),
      recordName,
      expiresAt,
      instructions: `Add a DNS TXT record at ${recordName} with value "${value}".`,
    };
  }

  if (method === 'email_otp') {
    const otp = generateNumericOtp(8);
    return {
      method,
      plaintextToken: otp,
      tokenHash: hashToken(otp, hmacSecret),
      recordName: null,
      expiresAt,
      instructions: `Enter the 8-digit one-time verification code sent to ${target.value}.`,
    };
  }

  const bioToken = `${DNS_TXT_PREFIX}${generateOpaqueToken(16)}`;
  return {
    method,
    plaintextToken: bioToken,
    tokenHash: hashToken(bioToken, hmacSecret),
    recordName: target.platform,
    expiresAt,
    instructions: `Place "${bioToken}" in the public profile bio for "${target.value}" on ${target.platform}. Proof covers this platform only.`,
  };
}

export interface VerificationProviders {
  resolveTxt: (hostname: string) => Promise<string[][]>;
  sendEmailOtp?: (input: { to: string; code: string; expiresAt: Date }) => Promise<void>;
  fetchProfileBio?: (input: { platform: string; username: string }) => Promise<string | null>;
}

export const defaultVerificationProviders: VerificationProviders = {
  resolveTxt: (hostname: string) => dns.resolveTxt(hostname),
  // Intentionally undefined until SMTP transport is configured (fails closed with 503).
  sendEmailOtp: undefined,
  // Intentionally undefined until Phase 4 pinned platform rules are approved (fails closed with 501).
  fetchProfileBio: undefined,
};

export function checkDnsTxtProof(records: string[][], expectedHash: string, hmacSecret: string): boolean {
  for (const chunks of records) {
    const joined = chunks.join('').trim();
    if (verifyTokenHash(joined, expectedHash, hmacSecret)) {
      return true;
    }
  }
  return false;
}

export function checkBioContainsProof(bioText: string, expectedHash: string, hmacSecret: string): boolean {
  const candidates = bioText.match(/exposure-audit-verify=[A-Za-z0-9_-]+/g) ?? [];
  for (const candidate of candidates) {
    if (verifyTokenHash(candidate, expectedHash, hmacSecret)) {
      return true;
    }
  }
  return false;
}
