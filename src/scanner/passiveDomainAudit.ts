import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { FindingConfidence, FindingSeverity, FindingStatus } from './types';

const DOMAIN_LABEL_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

function isPrivateOrReservedHostname(hostname: string): boolean {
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
    if (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd')
    ) {
      return true;
    }
  }
  return false;
}

function normalizeDomain(input: string): string {
  const trimmed = input.trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed || trimmed.length > 253) {
    throw new Error('Domain must be between 1 and 253 characters.');
  }
  if (trimmed.includes('://') || trimmed.includes('/') || trimmed.includes(':') || trimmed.includes(' ')) {
    throw new Error('Enter a bare domain name (for example, example.com) without scheme, port, or path.');
  }
  if (net.isIP(trimmed) !== 0) {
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

function isHostInDomainScope(candidateHost: string, baseDomain: string): boolean {
  let host: string;
  let apex: string;
  try {
    host = normalizeDomain(candidateHost);
    apex = normalizeDomain(baseDomain);
  } catch {
    return false;
  }
  if (host === apex) return true;
  return host.endsWith(`.${apex}`);
}

export interface PassiveFindingCandidate {
  type: string;
  value: string;
  source: string;
  confidence: FindingConfidence;
  severity: FindingSeverity;
  status: FindingStatus;
  platform: string | null;
}

export interface DnsSnapshot {
  domain: string;
  a: string[];
  aaaa: string[];
  ns: string[];
  mx: Array<{ exchange: string; priority: number }>;
  txt: string[];
  dmarcTxt: string[];
  caa: Array<{ critical?: number; issue?: string; issuewild?: string; iodef?: string }>;
}

export interface TlsSnapshot {
  reachable: boolean;
  protocol: string | null;
  authorized: boolean;
  authorizationError: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  issuer: string | null;
  error: string | null;
}

export interface DkimBimiSnapshot {
  domain: string;
  hasMx: boolean;
  foundSelectors: Array<{ selector: string; record: string }>;
  bimiRecord: string | null;
}

export interface DnssecWildcardSnapshot {
  domain: string;
  dnssecStatus: 'enabled' | 'not_enabled' | 'unknown';
  dnssecDetail: string;
  wildcardDetected: boolean;
  wildcardIps: string[];
}

export interface HttpSecuritySnapshot {
  domain: string;
  reachable: boolean;
  finalUrl: string | null;
  statusCode: number | null;
  headers: Record<string, string>;
  setCookies: string[];
  securityTxt: {
    found: boolean;
    statusCode: number | null;
    body: string | null;
  };
  error: string | null;
}

export const COMMON_DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  's1',
  's2',
  'dkim',
  'mail',
  'mandrill',
  'sendgrid',
  'amazonses',
] as const;

export function analyzeDnsSnapshot(snapshot: DnsSnapshot): PassiveFindingCandidate[] {
  const findings: PassiveFindingCandidate[] = [];
  const source = 'scanner:passive_dns';

  for (const ip of snapshot.a) {
    findings.push({ type: 'dns_a', value: ip, source, confidence: 'verified', severity: 'info', status: 'open', platform: null });
  }
  for (const ip of snapshot.aaaa) {
    findings.push({ type: 'dns_aaaa', value: ip, source, confidence: 'verified', severity: 'info', status: 'open', platform: null });
  }
  for (const nameserver of snapshot.ns) {
    findings.push({ type: 'dns_ns', value: nameserver, source, confidence: 'verified', severity: 'info', status: 'open', platform: null });
  }
  for (const mx of snapshot.mx) {
    findings.push({
      type: 'dns_mx',
      value: `${mx.priority} ${mx.exchange}`,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
  }

  // SPF posture check.
  const spfRecords = snapshot.txt.filter((t) => /^v=spf1\b/i.test(t.trim()));
  if (spfRecords.length === 0) {
    findings.push({
      type: 'spf_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: snapshot.mx.length > 0 ? 'medium' : 'low',
      status: 'open',
      platform: null,
    });
  } else if (spfRecords.length > 1) {
    findings.push({
      type: 'spf_multiple',
      value: `${spfRecords.length} SPF TXT records found`,
      source,
      confidence: 'verified',
      severity: 'medium',
      status: 'open',
      platform: null,
    });
  } else {
    const spf = spfRecords[0].trim();
    if (/\+all\b/i.test(spf)) {
      findings.push({ type: 'spf_permissive', value: spf, source, confidence: 'verified', severity: 'high', status: 'open', platform: null });
    } else if (/\?all\b/i.test(spf)) {
      findings.push({ type: 'spf_neutral', value: spf, source, confidence: 'verified', severity: 'low', status: 'open', platform: null });
    } else {
      findings.push({ type: 'spf_policy', value: spf, source, confidence: 'verified', severity: 'info', status: 'fixed', platform: null });
    }
  }

  // DMARC posture check.
  const dmarcRecords = snapshot.dmarcTxt.filter((t) => /^v=dmarc1\b/i.test(t.trim()));
  if (dmarcRecords.length === 0) {
    findings.push({
      type: 'dmarc_missing',
      value: `_dmarc.${snapshot.domain}`,
      source,
      confidence: 'verified',
      severity: snapshot.mx.length > 0 ? 'high' : 'medium',
      status: 'open',
      platform: null,
    });
  } else {
    const dmarc = dmarcRecords[0].trim();
    const policy = dmarc.match(/\bp=([a-z]+)/i)?.[1]?.toLowerCase() ?? '';
    if (policy === 'none') {
      findings.push({ type: 'dmarc_monitor_only', value: dmarc, source, confidence: 'verified', severity: 'medium', status: 'open', platform: null });
    } else if (policy === 'quarantine' || policy === 'reject') {
      findings.push({ type: 'dmarc_policy', value: dmarc, source, confidence: 'verified', severity: 'info', status: 'fixed', platform: null });
    } else {
      findings.push({ type: 'dmarc_invalid', value: dmarc, source, confidence: 'verified', severity: 'medium', status: 'open', platform: null });
    }
  }

  // CAA posture check.
  if (snapshot.caa.length === 0) {
    findings.push({ type: 'caa_missing', value: snapshot.domain, source, confidence: 'verified', severity: 'low', status: 'open', platform: null });
  } else {
    for (const caa of snapshot.caa) {
      const value = caa.issue
        ? `issue "${caa.issue}"`
        : caa.issuewild
          ? `issuewild "${caa.issuewild}"`
          : caa.iodef
            ? `iodef "${caa.iodef}"`
            : 'caa record';
      findings.push({ type: 'caa_record', value, source, confidence: 'verified', severity: 'info', status: 'fixed', platform: null });
    }
  }

  return findings;
}

export function analyzeDkimAndBimi(snapshot: DkimBimiSnapshot): PassiveFindingCandidate[] {
  const source = 'scanner:passive_dns';
  const findings: PassiveFindingCandidate[] = [];

  if (snapshot.foundSelectors.length === 0) {
    findings.push({
      type: 'dkim_not_found',
      value: `No common selector found (${COMMON_DKIM_SELECTORS.slice(0, 6).join(', ')}, …)`,
      source,
      confidence: 'medium',
      severity: snapshot.hasMx ? 'medium' : 'info',
      status: snapshot.hasMx ? 'open' : 'unknown',
      platform: null,
    });
  } else {
    for (const { selector, record } of snapshot.foundSelectors) {
      const pTag = record.match(/\bp=([^;\s]*)/i)?.[1] ?? '';
      if (!pTag) {
        findings.push({
          type: 'dkim_revoked',
          value: `${selector}._domainkey.${snapshot.domain}`,
          source,
          confidence: 'verified',
          severity: 'low',
          status: 'open',
          platform: null,
        });
      } else {
        findings.push({
          type: 'dkim_selector',
          value: `${selector}._domainkey.${snapshot.domain}`,
          source,
          confidence: 'verified',
          severity: 'info',
          status: 'fixed',
          platform: null,
        });
      }
    }
  }

  if (snapshot.bimiRecord) {
    findings.push({
      type: 'bimi_record',
      value: `default._bimi.${snapshot.domain}`,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'fixed',
      platform: null,
    });
  } else if (snapshot.hasMx) {
    findings.push({
      type: 'bimi_missing',
      value: `default._bimi.${snapshot.domain}`,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
  }

  return findings;
}

export function analyzeDnssecAndWildcard(snapshot: DnssecWildcardSnapshot): PassiveFindingCandidate[] {
  const source = 'scanner:passive_dns';
  const findings: PassiveFindingCandidate[] = [];

  if (snapshot.dnssecStatus === 'enabled') {
    findings.push({
      type: 'dnssec_enabled',
      value: snapshot.dnssecDetail,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'fixed',
      platform: null,
    });
  } else if (snapshot.dnssecStatus === 'not_enabled') {
    findings.push({
      type: 'dnssec_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  } else {
    findings.push({
      type: 'dnssec_unknown',
      value: snapshot.dnssecDetail,
      source,
      confidence: 'unknown',
      severity: 'info',
      status: 'unknown',
      platform: null,
    });
  }

  if (snapshot.wildcardDetected) {
    findings.push({
      type: 'dns_wildcard_detected',
      value: `*.${snapshot.domain} -> ${snapshot.wildcardIps.join(', ')}`,
      source,
      confidence: 'high',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  } else {
    findings.push({
      type: 'dns_no_wildcard',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'fixed',
      platform: null,
    });
  }

  return findings;
}

export function analyzeTlsSnapshot(domain: string, snapshot: TlsSnapshot): PassiveFindingCandidate[] {
  const source = 'scanner:passive_tls';
  if (!snapshot.reachable) {
    return snapshot.error
      ? [
          {
            type: 'tls_unreachable',
            value: `${domain}:443 (${snapshot.error})`,
            source,
            confidence: 'unknown',
            severity: 'info',
            status: 'unknown',
            platform: null,
          },
        ]
      : [];
  }

  const findings: PassiveFindingCandidate[] = [];
  if (snapshot.protocol === 'TLSv1' || snapshot.protocol === 'TLSv1.1' || snapshot.protocol === 'SSLv3') {
    findings.push({
      type: 'tls_legacy_protocol',
      value: `${domain} negotiated ${snapshot.protocol}`,
      source,
      confidence: 'verified',
      severity: 'high',
      status: 'open',
      platform: null,
    });
  } else if (snapshot.protocol) {
    findings.push({
      type: 'tls_protocol',
      value: snapshot.protocol,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'fixed',
      platform: null,
    });
  }

  if (snapshot.daysUntilExpiry !== null) {
    if (snapshot.daysUntilExpiry < 0) {
      findings.push({
        type: 'tls_expired',
        value: `Certificate expired ${Math.abs(snapshot.daysUntilExpiry)} day(s) ago (${snapshot.validTo ?? 'unknown'})`,
        source,
        confidence: 'verified',
        severity: 'critical',
        status: 'open',
        platform: null,
      });
    } else if (snapshot.daysUntilExpiry <= 30) {
      findings.push({
        type: 'tls_expiring_soon',
        value: `Expires in ${snapshot.daysUntilExpiry} day(s) (${snapshot.validTo ?? 'unknown'})`,
        source,
        confidence: 'verified',
        severity: 'high',
        status: 'open',
        platform: null,
      });
    } else {
      findings.push({
        type: 'tls_certificate',
        value: `Valid until ${snapshot.validTo ?? 'unknown'}${snapshot.issuer ? ` · ${snapshot.issuer}` : ''}`,
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
    }
  }

  if (!snapshot.authorized && snapshot.authorizationError) {
    findings.push({
      type: 'tls_cert_untrusted',
      value: snapshot.authorizationError,
      source,
      confidence: 'verified',
      severity: 'high',
      status: 'open',
      platform: null,
    });
  }

  return findings;
}

export function analyzeHttpSecurity(snapshot: HttpSecuritySnapshot, now: Date = new Date()): PassiveFindingCandidate[] {
  const source = 'scanner:passive_http';
  if (!snapshot.reachable) {
    return snapshot.error
      ? [
          {
            type: 'http_unreachable',
            value: `${snapshot.domain} (${snapshot.error})`,
            source,
            confidence: 'unknown',
            severity: 'info',
            status: 'unknown',
            platform: null,
          },
        ]
      : [];
  }

  const findings: PassiveFindingCandidate[] = [];
  const h = snapshot.headers;

  // 1. Strict-Transport-Security (HSTS)
  const hsts = h['strict-transport-security'];
  if (!hsts) {
    findings.push({
      type: 'http_hsts_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'medium',
      status: 'open',
      platform: null,
    });
  } else {
    const maxAge = Number.parseInt(hsts.match(/max-age=(\d+)/i)?.[1] ?? '0', 10);
    if (maxAge < 15552000) {
      findings.push({
        type: 'http_hsts_short',
        value: `max-age=${maxAge}`,
        source,
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      });
    } else {
      findings.push({
        type: 'http_hsts_present',
        value: hsts,
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
    }
  }

  // 2. Content-Security-Policy (CSP)
  const csp = h['content-security-policy'];
  const hasFrameAncestors = Boolean(csp && /frame-ancestors\b/i.test(csp));
  if (!csp) {
    findings.push({
      type: 'http_csp_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'medium',
      status: 'open',
      platform: null,
    });
  } else {
    const weakTokens: string[] = [];
    if (/'unsafe-inline'/i.test(csp)) weakTokens.push('unsafe-inline');
    if (/'unsafe-eval'/i.test(csp)) weakTokens.push('unsafe-eval');
    if (weakTokens.length > 0) {
      findings.push({
        type: 'http_csp_weak',
        value: `CSP allows ${weakTokens.join(', ')}`,
        source,
        confidence: 'verified',
        severity: 'medium',
        status: 'open',
        platform: null,
      });
    } else {
      findings.push({
        type: 'http_csp_present',
        value: 'CSP header configured without unsafe-inline/unsafe-eval',
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
    }
  }

  // 3. X-Content-Type-Options
  const xcto = h['x-content-type-options'];
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      type: 'http_xcto_missing',
      value: xcto ? `Value: ${xcto}` : snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  }

  // 4. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
  const xfo = h['x-frame-options'];
  if (!hasFrameAncestors && !xfo) {
    findings.push({
      type: 'http_frame_protection_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  }

  // 5. Referrer-Policy
  const referrer = h['referrer-policy'];
  if (!referrer) {
    findings.push({
      type: 'http_referrer_policy_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  } else if (/unsafe-url/i.test(referrer)) {
    findings.push({
      type: 'http_referrer_policy_weak',
      value: referrer,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  }

  // 6. Permissions-Policy
  if (!h['permissions-policy']) {
    findings.push({
      type: 'http_permissions_policy_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
  }

  // 7. Cookie flags (NEVER stores cookie values — only cookie name + missing flags!)
  for (const rawCookie of snapshot.setCookies) {
    const parts = rawCookie.split(';').map((p) => p.trim());
    const name = parts[0]?.split('=')[0]?.trim() || 'unnamed_cookie';
    const attrs = parts.slice(1).map((a) => a.toLowerCase());
    const missing: string[] = [];
    if (!attrs.includes('secure')) missing.push('Secure');
    if (!attrs.includes('httponly')) missing.push('HttpOnly');
    if (!attrs.some((a) => a.startsWith('samesite='))) missing.push('SameSite');
    if (missing.length > 0) {
      findings.push({
        type: 'http_cookie_insecure',
        value: `Cookie "${name}" missing ${missing.join(', ')}`,
        source,
        confidence: 'verified',
        severity: missing.includes('Secure') ? 'medium' : 'low',
        status: 'open',
        platform: null,
      });
    }
  }

  // 8. /.well-known/security.txt (RFC 9116)
  if (!snapshot.securityTxt.found || !snapshot.securityTxt.body) {
    findings.push({
      type: 'security_txt_missing',
      value: `https://${snapshot.domain}/.well-known/security.txt`,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  } else {
    const body = snapshot.securityTxt.body;
    const hasContact = /^Contact:\s*\S+/im.test(body);
    const expiresMatch = body.match(/^Expires:\s*(.+)$/im)?.[1]?.trim();
    const expiresDate = expiresMatch ? new Date(expiresMatch) : null;

    if (!hasContact) {
      findings.push({
        type: 'security_txt_incomplete',
        value: 'Missing Contact field in security.txt',
        source,
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      });
    } else if (!expiresDate || Number.isNaN(expiresDate.getTime())) {
      findings.push({
        type: 'security_txt_incomplete',
        value: 'Missing or invalid Expires field in security.txt',
        source,
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      });
    } else if (expiresDate.getTime() < now.getTime()) {
      findings.push({
        type: 'security_txt_expired',
        value: `Expired ${expiresDate.toISOString().slice(0, 10)}`,
        source,
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      });
    } else {
      findings.push({
        type: 'security_txt_present',
        value: `Valid until ${expiresDate.toISOString().slice(0, 10)}`,
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
    }
  }

  return findings;
}

async function safeResolve<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

export async function collectDnsSnapshot(rawDomain: string): Promise<DnsSnapshot> {
  const domain = normalizeDomain(rawDomain);
  const [a, aaaa, ns, mx, txtRaw, dmarcRaw, caa] = await Promise.all([
    safeResolve(() => dns.resolve4(domain), []),
    safeResolve(() => dns.resolve6(domain), []),
    safeResolve(() => dns.resolveNs(domain), []),
    safeResolve(() => dns.resolveMx(domain), []),
    safeResolve(() => dns.resolveTxt(domain), []),
    safeResolve(() => dns.resolveTxt(`_dmarc.${domain}`), []),
    safeResolve(() => dns.resolveCaa(domain), []),
  ]);

  return {
    domain,
    a,
    aaaa,
    ns,
    mx: mx.map((r) => ({ exchange: r.exchange, priority: r.priority })),
    txt: txtRaw.map((chunks) => chunks.join('')),
    dmarcTxt: dmarcRaw.map((chunks) => chunks.join('')),
    caa: caa.map((r) => ({
      critical: r.critical,
      issue: r.issue,
      issuewild: r.issuewild,
      iodef: r.iodef,
    })),
  };
}

export async function collectDkimAndBimiSnapshot(domain: string, hasMx: boolean): Promise<DkimBimiSnapshot> {
  const selectorChecks = await Promise.all(
    COMMON_DKIM_SELECTORS.map(async (selector): Promise<{ selector: string; record: string } | null> => {
      const records = await safeResolve(() => dns.resolveTxt(`${selector}._domainkey.${domain}`), []);
      const joined = records.map((c) => c.join('')).find((r) => /v=DKIM1|k=rsa|p=/i.test(r));
      return joined ? { selector, record: joined } : null;
    }),
  );

  const bimiRaw = await safeResolve(() => dns.resolveTxt(`default._bimi.${domain}`), []);
  const bimiRecord = bimiRaw.map((c) => c.join('')).find((r) => /^v=BIMI1\b/i.test(r)) ?? null;

  return {
    domain,
    hasMx,
    foundSelectors: selectorChecks.filter((item): item is { selector: string; record: string } => item !== null),
    bimiRecord,
  };
}

function encodeDnsName(name: string): Buffer {
  const labels = name.replace(/\.+$/, '').split('.');
  const parts: Buffer[] = [];
  for (const label of labels) {
    const buf = Buffer.from(label, 'ascii');
    parts.push(Buffer.from([buf.length]), buf);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

/**
 * Minimal read-only DNS UDP query for DS (43) / DNSKEY (48) to detect DNSSEC.
 * Returns null on timeout/error so blocked networks report "unknown", never "missing".
 */
function queryDnsRecordCount(serverIp: string, domain: string, rrType: number): Promise<number | null> {
  if (net.isIPv4(serverIp) === false) return Promise.resolve(null);
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const txId = crypto.randomBytes(2);
    const header = Buffer.concat([
      txId,
      Buffer.from([0x01, 0x20]), // RD=1, AD=1
      Buffer.from([0x00, 0x01]), // QDCOUNT=1
      Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    ]);
    const qname = encodeDnsName(domain);
    const qmeta = Buffer.alloc(4);
    qmeta.writeUInt16BE(rrType, 0);
    qmeta.writeUInt16BE(1, 2);
    const packet = Buffer.concat([header, qname, qmeta]);

    let settled = false;
    const done = (result: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // ignore
      }
      resolve(result);
    };

    const timer = setTimeout(() => done(null), 2500);
    socket.once('error', () => done(null));
    socket.once('message', (msg) => {
      if (msg.length < 12 || !msg.subarray(0, 2).equals(txId)) {
        done(null);
        return;
      }
      const rcode = msg[3] & 0x0f;
      if (rcode !== 0 && rcode !== 3) {
        done(null);
        return;
      }
      done(msg.readUInt16BE(6));
    });

    socket.send(packet, 53, serverIp, (err) => {
      if (err) done(null);
    });
  });
}

export async function collectDnssecAndWildcardSnapshot(domain: string): Promise<DnssecWildcardSnapshot> {
  const randomLabel = `ea-${crypto.randomBytes(12).toString('hex')}`;
  const [wc4, wc6] = await Promise.all([
    safeResolve(() => dns.resolve4(`${randomLabel}.${domain}`), []),
    safeResolve(() => dns.resolve6(`${randomLabel}.${domain}`), []),
  ]);
  const wildcardIps = [...wc4, ...wc6];

  const servers = dns.getServers().filter((s) => net.isIPv4(s));
  let dnssecStatus: DnssecWildcardSnapshot['dnssecStatus'] = 'unknown';
  let dnssecDetail = 'Unable to query DS/DNSKEY records from system resolver';

  if (servers.length > 0) {
    const serverIp = servers[0];
    const [dsCount, dnskeyCount] = await Promise.all([
      queryDnsRecordCount(serverIp, domain, 43),
      queryDnsRecordCount(serverIp, domain, 48),
    ]);

    if (dsCount !== null && dnskeyCount !== null) {
      if (dsCount > 0 && dnskeyCount > 0) {
        dnssecStatus = 'enabled';
        dnssecDetail = `${dsCount} DS and ${dnskeyCount} DNSKEY record(s) found`;
      } else if (dnskeyCount > 0 && dsCount === 0) {
        dnssecStatus = 'not_enabled';
        dnssecDetail = `${domain} (DNSKEY present without parent DS delegation)`;
      } else {
        dnssecStatus = 'not_enabled';
        dnssecDetail = domain;
      }
    }
  }

  return {
    domain,
    dnssecStatus,
    dnssecDetail,
    wildcardDetected: wildcardIps.length > 0,
    wildcardIps,
  };
}

export async function collectTlsSnapshot(rawDomain: string, resolvedIps: string[]): Promise<TlsSnapshot> {
  const domain = normalizeDomain(rawDomain);
  const publicIp = resolvedIps.find((ip) => net.isIP(ip) !== 0 && !isPrivateOrReservedHostname(ip));
  if (!publicIp) {
    return {
      reachable: false,
      protocol: null,
      authorized: false,
      authorizationError: null,
      validTo: null,
      daysUntilExpiry: null,
      issuer: null,
      error: resolvedIps.length === 0 ? 'no public IP resolved' : 'private or reserved IP blocked',
    };
  }

  return new Promise<TlsSnapshot>((resolve) => {
    const socket = tls.connect({
      host: publicIp,
      port: 443,
      servername: domain,
      rejectUnauthorized: false,
      timeout: 5000,
    });

    let settled = false;
    const finish = (snapshot: TlsSnapshot) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(snapshot);
    };

    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol() || null;
      const validToDate = cert?.valid_to ? new Date(cert.valid_to) : null;
      const daysUntilExpiry =
        validToDate && !Number.isNaN(validToDate.getTime())
          ? Math.floor((validToDate.getTime() - Date.now()) / (24 * 60 * 60 * 1000))
          : null;
      const issuer = cert?.issuer?.O || cert?.issuer?.CN || null;
      const authErr = socket.authorizationError ? String(socket.authorizationError) : null;

      finish({
        reachable: true,
        protocol,
        authorized: socket.authorized,
        authorizationError: authErr,
        validTo: validToDate && !Number.isNaN(validToDate.getTime()) ? validToDate.toISOString().slice(0, 10) : null,
        daysUntilExpiry,
        issuer: Array.isArray(issuer) ? issuer[0] ?? null : issuer,
        error: null,
      });
    });

    socket.once('timeout', () => {
      finish({ reachable: false, protocol: null, authorized: false, authorizationError: null, validTo: null, daysUntilExpiry: null, issuer: null, error: 'connection timed out' });
    });
    socket.once('error', (err) => {
      finish({ reachable: false, protocol: null, authorized: false, authorizationError: null, validTo: null, daysUntilExpiry: null, issuer: null, error: err.message || 'TLS connection failed' });
    });
  });
}

function safeHttpsGet(
  hostname: string,
  pathName: string,
  publicIp: string,
  maxBytes = 16384,
): Promise<{ statusCode: number; headers: Record<string, string>; setCookies: string[]; body: string }> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: publicIp,
        port: 443,
        servername: hostname,
        path: pathName,
        method: 'GET',
        timeout: 5000,
        headers: {
          Host: hostname,
          'User-Agent': 'ExposureAudit/1.0 (+passive-osint)',
          Accept: 'text/plain,text/html,*/*;q=0.5',
        },
      },
      (res) => {
        const headers: Record<string, string> = {};
        const setCookies: string[] = [];
        for (const [k, v] of Object.entries(res.headers)) {
          const lower = k.toLowerCase();
          if (lower === 'set-cookie') {
            if (Array.isArray(v)) setCookies.push(...v);
            else if (typeof v === 'string') setCookies.push(v);
          } else if (typeof v === 'string') {
            headers[lower] = v;
          } else if (Array.isArray(v)) {
            headers[lower] = v.join(', ');
          }
        }
        const chunks: Buffer[] = [];
        let received = 0;
        res.on('data', (chunk: Buffer) => {
          if (received < maxBytes) {
            const slice = chunk.subarray(0, maxBytes - received);
            chunks.push(slice);
            received += slice.length;
          }
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers,
            setCookies,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.once('timeout', () => {
      req.destroy(new Error('HTTP request timed out'));
    });
    req.once('error', reject);
    req.end();
  });
}

export async function collectHttpSecuritySnapshot(
  rawDomain: string,
  resolvedIps: string[],
): Promise<HttpSecuritySnapshot> {
  const domain = normalizeDomain(rawDomain);
  const publicIp = resolvedIps.find((ip) => net.isIP(ip) !== 0 && !isPrivateOrReservedHostname(ip));
  if (!publicIp) {
    return {
      domain,
      reachable: false,
      finalUrl: null,
      statusCode: null,
      headers: {},
      setCookies: [],
      securityTxt: { found: false, statusCode: null, body: null },
      error: resolvedIps.length === 0 ? 'no public IP resolved' : 'private or reserved IP blocked',
    };
  }

  try {
    let currentHost = domain;
    let currentPath = '/';
    let currentIp = publicIp;
    let lastRes: { statusCode: number; headers: Record<string, string>; setCookies: string[]; body: string } | null = null;
    const allCookies: string[] = [];

    for (let hop = 0; hop < 3; hop += 1) {
      const res = await safeHttpsGet(currentHost, currentPath, currentIp);
      allCookies.push(...res.setCookies);
      lastRes = res;

      const loc = res.headers.location;
      if (res.statusCode >= 300 && res.statusCode < 400 && loc) {
        let nextUrl: URL;
        try {
          nextUrl = new URL(loc, `https://${currentHost}${currentPath}`);
        } catch {
          break;
        }
        if (nextUrl.protocol !== 'https:' || !isHostInDomainScope(nextUrl.hostname, domain)) {
          break;
        }
        if (nextUrl.hostname !== currentHost) {
          const nextIps = [
            ...(await safeResolve(() => dns.resolve4(nextUrl.hostname), [])),
            ...(await safeResolve(() => dns.resolve6(nextUrl.hostname), [])),
          ];
          const nextPublic = nextIps.find((ip) => net.isIP(ip) !== 0 && !isPrivateOrReservedHostname(ip));
          if (!nextPublic) break;
          currentHost = nextUrl.hostname;
          currentIp = nextPublic;
        }
        currentPath = `${nextUrl.pathname || '/'}${nextUrl.search || ''}`;
        continue;
      }
      break;
    }

    let securityTxt: HttpSecuritySnapshot['securityTxt'] = { found: false, statusCode: null, body: null };
    try {
      const txtRes = await safeHttpsGet(domain, '/.well-known/security.txt', publicIp, 8192);
      const isPlain = (txtRes.headers['content-type'] ?? '').toLowerCase().includes('text/plain');
      const ok = txtRes.statusCode === 200 && (isPlain || /^Contact:/im.test(txtRes.body));
      securityTxt = {
        found: ok,
        statusCode: txtRes.statusCode,
        body: ok ? txtRes.body : null,
      };
    } catch {
      securityTxt = { found: false, statusCode: null, body: null };
    }

    return {
      domain,
      reachable: true,
      finalUrl: `https://${currentHost}${currentPath}`,
      statusCode: lastRes?.statusCode ?? null,
      headers: lastRes?.headers ?? {},
      setCookies: allCookies,
      securityTxt,
      error: null,
    };
  } catch (err) {
    return {
      domain,
      reachable: false,
      finalUrl: null,
      statusCode: null,
      headers: {},
      setCookies: [],
      securityTxt: { found: false, statusCode: null, body: null },
      error: err instanceof Error ? err.message : 'HTTPS request failed',
    };
  }
}

export async function runPassiveDomainAudit(rawDomain: string): Promise<PassiveFindingCandidate[]> {
  const dnsSnapshot = await collectDnsSnapshot(rawDomain);
  const resolvedIps = [...dnsSnapshot.a, ...dnsSnapshot.aaaa];
  const [tlsSnapshot, dkimBimiSnapshot, dnssecWcSnapshot, httpSnapshot] = await Promise.all([
    collectTlsSnapshot(dnsSnapshot.domain, resolvedIps),
    collectDkimAndBimiSnapshot(dnsSnapshot.domain, dnsSnapshot.mx.length > 0),
    collectDnssecAndWildcardSnapshot(dnsSnapshot.domain),
    collectHttpSecuritySnapshot(dnsSnapshot.domain, resolvedIps),
  ]);

  return [
    ...analyzeDnsSnapshot(dnsSnapshot),
    ...analyzeDkimAndBimi(dkimBimiSnapshot),
    ...analyzeDnssecAndWildcard(dnssecWcSnapshot),
    ...analyzeTlsSnapshot(dnsSnapshot.domain, tlsSnapshot),
    ...analyzeHttpSecurity(httpSnapshot),
  ];
}
