import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { FindingConfidence, FindingSeverity, FindingStatus } from './types';
import { isPrivateOrReservedHostname, normalizeDomain } from './validation';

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

export function analyzeDnsSnapshot(snapshot: DnsSnapshot): PassiveFindingCandidate[] {
  const findings: PassiveFindingCandidate[] = [];
  const source = 'gateway:passive_dns';

  for (const ip of snapshot.a) {
    findings.push({
      type: 'dns_a',
      value: ip,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
  }

  for (const ip of snapshot.aaaa) {
    findings.push({
      type: 'dns_aaaa',
      value: ip,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
  }

  for (const nameserver of snapshot.ns) {
    findings.push({
      type: 'dns_ns',
      value: nameserver,
      source,
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: null,
    });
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
      findings.push({
        type: 'spf_permissive',
        value: spf,
        source,
        confidence: 'verified',
        severity: 'high',
        status: 'open',
        platform: null,
      });
    } else if (/\?all\b/i.test(spf)) {
      findings.push({
        type: 'spf_neutral',
        value: spf,
        source,
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      });
    } else {
      findings.push({
        type: 'spf_policy',
        value: spf,
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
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
    const policyMatch = dmarc.match(/\bp=([a-z]+)/i);
    const policy = policyMatch?.[1]?.toLowerCase() ?? '';
    if (policy === 'none') {
      findings.push({
        type: 'dmarc_monitor_only',
        value: dmarc,
        source,
        confidence: 'verified',
        severity: 'medium',
        status: 'open',
        platform: null,
      });
    } else if (policy === 'quarantine' || policy === 'reject') {
      findings.push({
        type: 'dmarc_policy',
        value: dmarc,
        source,
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: null,
      });
    } else {
      findings.push({
        type: 'dmarc_invalid',
        value: dmarc,
        source,
        confidence: 'verified',
        severity: 'medium',
        status: 'open',
        platform: null,
      });
    }
  }

  // CAA posture check.
  if (snapshot.caa.length === 0) {
    findings.push({
      type: 'caa_missing',
      value: snapshot.domain,
      source,
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  } else {
    for (const caa of snapshot.caa) {
      const value = caa.issue
        ? `issue "${caa.issue}"`
        : caa.issuewild
          ? `issuewild "${caa.issuewild}"`
          : caa.iodef
            ? `iodef "${caa.iodef}"`
            : 'caa record';
      findings.push({
        type: 'caa_record',
        value,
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

export function analyzeTlsSnapshot(domain: string, snapshot: TlsSnapshot): PassiveFindingCandidate[] {
  const source = 'gateway:passive_tls';
  if (!snapshot.reachable) {
    if (snapshot.error) {
      return [
        {
          type: 'tls_unreachable',
          value: `${domain}:443 (${snapshot.error})`,
          source,
          confidence: 'unknown',
          severity: 'info',
          status: 'unknown',
          platform: null,
        },
      ];
    }
    return [];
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

export async function collectTlsSnapshot(rawDomain: string, resolvedIps: string[]): Promise<TlsSnapshot> {
  const domain = normalizeDomain(rawDomain);
  // Strict SSRF guard: only connect to a resolved public IP address.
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
      finish({
        reachable: false,
        protocol: null,
        authorized: false,
        authorizationError: null,
        validTo: null,
        daysUntilExpiry: null,
        issuer: null,
        error: 'connection timed out',
      });
    });

    socket.once('error', (err) => {
      finish({
        reachable: false,
        protocol: null,
        authorized: false,
        authorizationError: null,
        validTo: null,
        daysUntilExpiry: null,
        issuer: null,
        error: err.message || 'TLS connection failed',
      });
    });
  });
}

export async function runPassiveDomainAudit(rawDomain: string): Promise<PassiveFindingCandidate[]> {
  const dnsSnapshot = await collectDnsSnapshot(rawDomain);
  const tlsSnapshot = await collectTlsSnapshot(dnsSnapshot.domain, [...dnsSnapshot.a, ...dnsSnapshot.aaaa]);
  return [...analyzeDnsSnapshot(dnsSnapshot), ...analyzeTlsSnapshot(dnsSnapshot.domain, tlsSnapshot)];
}
