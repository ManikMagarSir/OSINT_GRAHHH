import type { FindingRecord, FindingSeverity, FindingStatus, TargetView } from './types';

export interface RankedFinding {
  id: string;
  type: string;
  value: string;
  source: string;
  confidence: FindingRecord['confidence'];
  severity: FindingSeverity;
  status: FindingStatus;
  platform: string | null;
  riskNote: string | null;
  updatedAt: string;
  fixStep: string;
  rank: number;
}

export interface ExposureReport {
  target: TargetView;
  generatedAt: string;
  format: 'json';
  findingsCount: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: RankedFinding[];
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const STATUS_ORDER: Record<FindingStatus, number> = {
  open: 0,
  unconfirmed: 1,
  unknown: 2,
  accepted: 3,
  fixed: 4,
};

const FIX_STEPS: Record<string, string> = {
  tls_expired:
    'Renew and deploy a valid TLS certificate immediately, and verify automated renewal (for example, ACME/Certbot) runs before expiry.',
  tls_expiring_soon:
    'Renew the TLS certificate before it expires and verify automated certificate rotation and monitoring are active.',
  tls_cert_untrusted:
    'Replace the untrusted or mismatched certificate with one issued by a public CA covering the exact hostname, and include the full certificate chain.',
  tls_legacy_protocol:
    'Disable TLS 1.0/1.1 (and SSLv3) on the server or load balancer and allow only TLS 1.2 and TLS 1.3.',
  dmarc_missing:
    'Add a TXT record at _dmarc.<domain> starting with "v=DMARC1; p=none; rua=mailto:dmarc@<domain>", review aggregate reports, then move to p=quarantine or p=reject.',
  dmarc_monitor_only:
    'After confirming legitimate mail sources pass SPF/DKIM, upgrade the _dmarc TXT policy from p=none to p=quarantine and then p=reject.',
  dmarc_invalid:
    'Fix the _dmarc TXT record syntax to include a valid policy tag (p=none, p=quarantine, or p=reject).',
  spf_missing:
    'Publish a single TXT SPF record (for example, "v=spf1 -all" if the domain sends no email, or explicitly authorize your mail providers).',
  spf_multiple:
    'Consolidate multiple v=spf1 TXT records into a single record; RFC 7208 treats multiple SPF records as a permanent error.',
  spf_permissive:
    'Replace "+all" in your SPF TXT record with "~all" (softfail) or "-all" (hardfail) so arbitrary hosts cannot spoof mail for your domain.',
  spf_neutral:
    'Tighten the SPF TXT record from "?all" to "~all" or "-all" once all legitimate sending servers are listed.',
  dkim_not_found:
    'Enable DKIM signing at your email provider and publish the selector TXT record under <selector>._domainkey.<domain>.',
  dkim_revoked:
    'This DKIM selector has an empty public key (revoked). Remove the stale selector or publish an active key.',
  dkim_selector: 'No action needed — active DKIM selector record found.',
  bimi_missing:
    'Optional: once DMARC is at p=quarantine or p=reject, publish default._bimi.<domain> if you want supported mail clients to show your brand logo.',
  bimi_record: 'No action needed — BIMI TXT record is published.',
  dnssec_missing:
    'Enable DNSSEC at your DNS host and publish the matching DS record at your domain registrar.',
  dnssec_unknown:
    'Check DNSSEC status with your DNS host or registrar; the passive DS/DNSKEY query timed out or was blocked.',
  dnssec_enabled: 'No action needed — DS and DNSKEY records are present.',
  dns_wildcard_detected:
    'Confirm wildcard DNS (*.domain) is intentional; otherwise remove it to prevent unintended subdomain takeover or routing confusion.',
  dns_no_wildcard: 'No action needed — random nonexistent subdomain did not resolve.',
  caa_missing:
    'Add a DNS CAA record (for example, 0 issue "letsencrypt.org") to restrict which Certificate Authorities may issue certificates for this domain.',
  http_hsts_missing:
    'Return "Strict-Transport-Security: max-age=31536000; includeSubDomains" on HTTPS responses.',
  http_hsts_short:
    'Increase HSTS max-age to at least 15552000 (180 days), ideally 31536000 (1 year).',
  http_hsts_present: 'No action needed — HSTS is enabled with a strong max-age.',
  http_csp_missing:
    'Add a Content-Security-Policy header restricting script-src, object-src, base-uri, and frame-ancestors.',
  http_csp_weak:
    'Remove unsafe-inline and unsafe-eval from Content-Security-Policy using nonces or SHA-256 script hashes.',
  http_csp_present: 'No action needed — Content-Security-Policy is present without unsafe-inline/unsafe-eval.',
  http_xcto_missing:
    'Add "X-Content-Type-Options: nosniff" to all HTTP responses.',
  http_frame_protection_missing:
    'Add CSP "frame-ancestors \'none\'" (or \'self\') or "X-Frame-Options: DENY" to prevent clickjacking.',
  http_referrer_policy_missing:
    'Add "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".',
  http_referrer_policy_weak:
    'Replace unsafe-url Referrer-Policy with "strict-origin-when-cross-origin" or "no-referrer".',
  http_permissions_policy_missing:
    'Add a Permissions-Policy header disabling unused browser APIs (for example, camera=(), microphone=(), geolocation=()).',
  http_cookie_insecure:
    'Set Secure, HttpOnly (for session cookies), and SameSite=Lax or Strict on all authentication/session cookies.',
  security_txt_missing:
    'Publish https://<domain>/.well-known/security.txt (RFC 9116) with Contact: and Expires: fields so researchers can report issues safely.',
  security_txt_incomplete:
    'Update /.well-known/security.txt to include both a valid Contact: URI and a future RFC 3339 Expires: date.',
  security_txt_expired:
    'Renew the Expires: date in /.well-known/security.txt so it remains in the future.',
  security_txt_present: 'No action needed — security.txt is published and unexpired.',
  http_unreachable:
    'Verify whether HTTPS should respond on port 443 and re-run the check if a firewall or timeout interrupted the request.',
  tls_unreachable:
    'Verify whether port 443 should be reachable on this host and re-run the check if a firewall or outage blocked the handshake.',
  dns_a: 'Confirm this IPv4 address belongs to your infrastructure and has no unintended exposed services.',
  dns_aaaa: 'Confirm this IPv6 address belongs to your infrastructure and shares the same firewall policy as IPv4.',
  dns_ns: 'Verify all listed nameservers are authorized and protected with registrar lock and MFA.',
  dns_mx: 'Verify mail exchangers are authorized and protected with SPF, DKIM, and DMARC.',
  spf_policy: 'No action needed — SPF record is present without a permissive +all mechanism.',
  dmarc_policy: 'No action needed — DMARC enforcement policy is active.',
  caa_record: 'No action needed — CAA certificate issuance restriction is configured.',
  tls_protocol: 'No action needed — modern TLS protocol negotiated.',
  tls_certificate: 'No action needed — certificate is valid for more than 30 days.',
};

export function getFixStep(findingType: string, status: FindingStatus): string {
  const normalized = findingType.trim().toLowerCase();
  if (normalized in FIX_STEPS) {
    return FIX_STEPS[normalized];
  }
  if (status === 'unconfirmed') {
    return 'Review manually whether this match belongs to you; no profile details were collected automatically.';
  }
  if (status === 'unknown') {
    return 'Check this source manually or re-run later; the lookup was blocked or timed out.';
  }
  return 'Review whether this exposure is intentional and restrict or remove unnecessary public details.';
}

export function buildRankedReport(
  target: TargetView,
  findings: FindingRecord[],
  now: Date = new Date(),
): ExposureReport {
  const sorted = findings.slice().sort((a, b) => {
    const statusDiff = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.type.localeCompare(b.type);
  });

  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const ranked: RankedFinding[] = sorted.map((f, index) => {
    summary[f.severity] += 1;
    return {
      id: f.id,
      type: f.type,
      value: f.value,
      source: f.source,
      confidence: f.confidence,
      severity: f.severity,
      status: f.status,
      platform: f.platform,
      riskNote: f.riskNote ?? null,
      updatedAt: (f.updatedAt ?? f.lastSeen).toISOString(),
      fixStep: getFixStep(f.type, f.status),
      rank: index + 1,
    };
  });

  return {
    target,
    generatedAt: now.toISOString(),
    format: 'json',
    findingsCount: ranked.length,
    summary,
    findings: ranked,
  };
}

function escapeMdCell(value: string): string {
  return value.replaceAll('|', '\\|').replaceAll(/\r?\n/g, ' ');
}

export function renderReportMarkdown(report: ExposureReport): string {
  const lines: string[] = [];
  const label = report.target.platform
    ? `${report.target.type}/${report.target.platform}: ${report.target.value}`
    : `${report.target.type}: ${report.target.value}`;

  lines.push(`# Exposure Audit Report — ${label}`);
  lines.push('');
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Verification status:** ${report.target.verification.status}`);
  if (report.target.verification.expiresAt) {
    lines.push(`- **Verification expires:** ${report.target.verification.expiresAt}`);
  }
  lines.push(
    `- **Summary:** ${report.summary.critical} critical · ${report.summary.high} high · ${report.summary.medium} medium · ${report.summary.low} low · ${report.summary.info} info`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No findings recorded for this target.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('## Ranked Exposures & Remediation');
  lines.push('');
  lines.push('| # | Severity | Status | Type | Value | Risk Note | Fix Step |');
  lines.push('|---|---|---|---|---|---|---|');

  for (const f of report.findings) {
    lines.push(
      `| ${f.rank} | ${f.severity} | ${f.status} | ${escapeMdCell(f.type)} | ${escapeMdCell(f.value)} | ${escapeMdCell(f.riskNote ?? '')} | ${escapeMdCell(f.fixStep)} |`,
    );
  }

  lines.push('');
  return `${lines.join('\n')}\n`;
}
