import net from 'node:net';
import type { TargetType } from './types';

export const PROHIBITED_FINDING_TYPES = new Set([
  'home_address',
  'residential_address',
  'family_detail',
  'family_member',
  'location_history',
  'gps_location',
  'leaked_password',
  'plaintext_password',
  'password_hash',
  'password',
]);

const DOMAIN_LABEL_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{2,64}$/;
const PLATFORM_REGEX = /^[a-z0-9][a-z0-9_-]{1,31}$/;

export function isIpAddress(value: string): boolean {
  return net.isIP(value) !== 0;
}

export function isPrivateOrReservedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  if (net.isIPv4(lower)) {
    const octets = lower.split('.').map((o) => Number.parseInt(o, 10));
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  if (net.isIPv6(lower)) {
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
  }
  return false;
}

export function normalizeDomain(input: string): string {
  const trimmed = input.trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed || trimmed.length > 253) {
    throw new Error('Domain must be between 1 and 253 characters.');
  }
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes(':') || trimmed.includes(' ')) {
    throw new Error('Enter a bare domain name (for example, example.com) without scheme, port, or path.');
  }
  if (isIpAddress(trimmed)) {
    throw new Error('IP addresses are not accepted as domain targets.');
  }
  if (isPrivateOrReservedHostname(trimmed)) {
    throw new Error('Private, loopback, and internal hostnames are not permitted.');
  }
  const labels = trimmed.split('.');
  if (labels.length < 2) {
    throw new Error('Domain must include a valid top-level domain (for example, example.com).');
  }
  for (const label of labels) {
    if (!DOMAIN_LABEL_REGEX.test(label)) {
      throw new Error(`Invalid domain label: "${label}".`);
    }
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || tld.length < 2) {
    throw new Error('Domain must end with a valid alphabetic top-level domain.');
  }
  return trimmed;
}

export function normalizeEmail(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed || trimmed.length > 254 || !EMAIL_REGEX.test(trimmed)) {
    throw new Error('Enter a valid email address.');
  }
  const domainPart = trimmed.split('@')[1];
  normalizeDomain(domainPart);
  return trimmed;
}

export function normalizeUsername(input: string): string {
  const trimmed = input.trim().replace(/^@+/, '');
  if (!USERNAME_REGEX.test(trimmed)) {
    throw new Error('Username must be 2–64 characters using letters, numbers, dots, underscores, or hyphens.');
  }
  return trimmed;
}

export function normalizePlatform(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!PLATFORM_REGEX.test(trimmed)) {
    throw new Error('Platform must be 2–32 lowercase characters (a–z, 0–9, underscore, hyphen).');
  }
  return trimmed;
}

export interface NormalizedTargetInput {
  type: TargetType;
  value: string;
  platform: string | null;
}

export function validateAndNormalizeTarget(raw: {
  type?: unknown;
  value?: unknown;
  platform?: unknown;
}): NormalizedTargetInput {
  if (raw.type !== 'domain' && raw.type !== 'email' && raw.type !== 'username') {
    throw new Error('Target type must be one of: domain, email, username.');
  }
  if (typeof raw.value !== 'string') {
    throw new Error('Target value must be a string.');
  }

  if (raw.type === 'domain') {
    if (raw.platform !== undefined && raw.platform !== null && raw.platform !== '') {
      throw new Error('Platform is only valid for username targets.');
    }
    return { type: 'domain', value: normalizeDomain(raw.value), platform: null };
  }

  if (raw.type === 'email') {
    if (raw.platform !== undefined && raw.platform !== null && raw.platform !== '') {
      throw new Error('Platform is only valid for username targets.');
    }
    return { type: 'email', value: normalizeEmail(raw.value), platform: null };
  }

  if (typeof raw.platform !== 'string' || !raw.platform.trim()) {
    throw new Error('Username targets require a specific platform (verification covers one platform only).');
  }
  return {
    type: 'username',
    value: normalizeUsername(raw.value),
    platform: normalizePlatform(raw.platform),
  };
}

/**
 * Checks whether a discovered host is strictly within a verified domain's scope.
 * Allows exact match and proper subdomains (e.g., api.example.com for example.com).
 * Rejects lookalikes (example.com.evil.com, notexample.com), IPs, and private hosts.
 */
export function isHostInDomainScope(candidateHost: string, verifiedDomain: string): boolean {
  let host: string;
  let apex: string;
  try {
    host = normalizeDomain(candidateHost);
    apex = normalizeDomain(verifiedDomain);
  } catch {
    return false;
  }
  if (host === apex) {
    return true;
  }
  return host.endsWith(`.${apex}`);
}

export function isProhibitedFindingType(findingType: string): boolean {
  return PROHIBITED_FINDING_TYPES.has(findingType.trim().toLowerCase());
}

export function assertFindingAllowed(findingType: string): void {
  if (isProhibitedFindingType(findingType)) {
    throw new Error(
      `Finding type "${findingType}" is forbidden (home addresses, family details, location history, and leaked passwords are never stored).`,
    );
  }
}
