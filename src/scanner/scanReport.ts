import type { FindingSeverity, FindingStatus } from './types';
import type { ScanAiRunRecord, ScanRecord, StoredFinding } from './sqliteStore';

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
  email_role_address:
    'Avoid registering sensitive personal accounts under shared role addresses (admin@, info@, support@); use a dedicated alias or MFA-protected individual inbox.',
  email_gravatar_public:
    'If you do not want this email linked to a public avatar, remove or swap the image on Gravatar.',
  email_gravatar_none: 'No public Gravatar avatar is exposed for this email address.',
  email_gravatar_unknown: 'Retry later when outbound HTTPS access to gravatar.com is available.',
  email_breach_check_skipped:
    'Check breach exposure directly on Have I Been Pwned or configure an HIBP API key if you want automated lookups.',
  username_profile_found:
    'Confirm whether this public profile belongs to you. If unused, delete it or remove identifying links/metadata; if unwanted impersonation, report it to the platform.',
  username_check_unknown:
    'Platform blocked or timed out the automated request. Open the profile URL manually in a browser to verify.',
  username_no_matches: 'No action needed for the checked platforms.',
  domain_site_profile: 'Public homepage metadata and preview image retrieved passively via HTTP(S).',
  phone_region_intel: 'E.164 country/region, timezone hint, and messaging pivot links.',
  phone_web_mention: 'Publicly indexed web page mentioning this phone number.',
  phone_search_unknown: 'Public web search was rate-limited or blocked — retry or pivot manually.',
  phone_caller_id_unverified: 'Private caller-ID (Truecaller/HLR) requires API credentials and is never guessed.',
  wayback_leaked_file:
    'Inspect the Wayback Machine snapshot for exposed credentials, config keys, or internal data; rotate affected secrets and clean up stale files.',
  wayback_archived_page:
    'Inspect the archived snapshot to review historical endpoints, exposed contact details, or forgotten pages.',
  wayback_check_unknown:
    'Wayback Machine CDX was rate-limited or timed out — retry historical discovery later or open web.archive.org directly.',
};

function getFixStep(findingType: string, status: FindingStatus | string): string {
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

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const STATUS_ORDER: Record<string, number> = {
  open: 0,
  unconfirmed: 1,
  unknown: 2,
  accepted: 3,
  fixed: 4,
};

export interface RankedScanFinding extends StoredFinding {
  rank: number;
  fixStep: string;
}

export interface ScanReport {
  scan: ScanRecord;
  generatedAt: string;
  findingsCount: number;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: RankedScanFinding[];
}

export type ScanGraphNodeKind = 'target' | 'dns' | 'mail' | 'tls' | 'http' | 'policy' | 'profile' | 'other';

export interface ScanGraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: ScanGraphNodeKind;
  severity: FindingSeverity;
  status: string;
  source: string;
  url: string | null;
  x: number;
  y: number;
}

export interface ScanGraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
}

export interface ScanGraph {
  scanId: string;
  nodes: ScanGraphNode[];
  edges: ScanGraphEdge[];
}

export function buildScanReport(scan: ScanRecord, findings: StoredFinding[], now: Date = new Date()): ScanReport {
  const sorted = [...findings].sort((a, b) => {
    const statusDiff = (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9);
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return a.type.localeCompare(b.type);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const ranked: RankedScanFinding[] = sorted.map((f, idx) => {
    counts[f.severity] += 1;
    const fixStep = f.fixStep?.trim() || getFixStep(f.type, f.status);
    return { ...f, rank: idx + 1, fixStep };
  });

  return {
    scan,
    generatedAt: now.toISOString(),
    findingsCount: ranked.length,
    counts,
    findings: ranked,
  };
}

function classifyScanFinding(type: string): ScanGraphNodeKind {
  const lower = type.toLowerCase();
  if (
    lower.startsWith('username_') ||
    lower.startsWith('email_gravatar') ||
    lower === 'domain_site_profile' ||
    lower.startsWith('phone_') ||
    lower.includes('github') ||
    lower.includes('pgp')
  ) {
    return 'profile';
  }
  if (lower.startsWith('tls_')) return 'tls';
  if (lower.startsWith('http_') || lower.startsWith('wayback_')) return 'http';
  if (
    lower.startsWith('dns_mx') ||
    lower.startsWith('spf_') ||
    lower.startsWith('dmarc_') ||
    lower.startsWith('dkim_') ||
    lower.startsWith('bimi_') ||
    lower.startsWith('email_')
  ) {
    return 'mail';
  }
  if (lower.startsWith('caa_') || lower.startsWith('dnssec_') || lower.startsWith('security_txt_')) {
    return 'policy';
  }
  if (lower.startsWith('dns_')) return 'dns';
  return 'other';
}

export function buildScanGraph(scan: ScanRecord, findings: StoredFinding[]): ScanGraph {
  const centerX = 480;
  const centerY = 280;
  const rootId = `scan:${scan.id}`;

  const nodes: ScanGraphNode[] = [
    {
      id: rootId,
      label: scan.inputValue,
      sublabel: scan.inputType,
      kind: 'target',
      severity: 'info',
      status: scan.status,
      source: 'sqlite:scan',
      url: null,
      x: centerX,
      y: centerY,
    },
  ];
  const edges: ScanGraphEdge[] = [];

  const count = findings.length;
  findings.forEach((f, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(count, 1) - Math.PI / 2;
    const radiusX = count > 12 ? 235 : count > 6 ? 210 : 185;
    const radiusY = count > 12 ? 132 : count > 6 ? 118 : 105;
    const nodeId = `finding:${f.id}`;
    const label =
      f.platform && (f.type === 'username_profile_found' || f.type === 'username_check_unknown')
        ? f.platform
        : f.type;
    const sub =
      f.type === 'username_check_unknown'
        ? 'unknown (blocked/timeout)'
        : f.value.length > 26
          ? `${f.value.slice(0, 23)}…`
          : f.value;

    nodes.push({
      id: nodeId,
      label,
      sublabel: sub,
      kind: classifyScanFinding(f.type),
      severity: f.severity,
      status: f.status,
      source: f.source,
      url: f.url,
      x: Math.round(centerX + Math.cos(angle) * radiusX),
      y: Math.round(centerY + Math.sin(angle) * radiusY),
    });

    edges.push({
      id: `edge:${rootId}->${nodeId}`,
      from: rootId,
      to: nodeId,
      label,
    });

    // Connect secondary cross-domain links and leaked/public emails from metadata so multi-hop links appear in Graph.
    const extraEntities: Array<{ id: string; label: string; sublabel: string; kind: ScanGraphNodeKind; url: string | null }> = [];
    for (const em of (f.metadata?.emails ?? []).slice(0, 3)) {
      extraEntities.push({
        id: `entity:email:${em.toLowerCase()}`,
        label: 'email',
        sublabel: em.toLowerCase(),
        kind: 'mail',
        url: null,
      });
    }
    for (const lnk of (f.metadata?.links ?? []).slice(0, 2)) {
      try {
        const host = new URL(lnk.url).hostname.toLowerCase();
        extraEntities.push({
          id: `entity:url:${lnk.url.toLowerCase()}`,
          label: lnk.label.slice(0, 18),
          sublabel: host,
          kind: 'other',
          url: lnk.url,
        });
      } catch {
        // Ignore malformed URL.
      }
    }

    extraEntities.forEach((ent, entIdx) => {
      if (!nodes.some((n) => n.id === ent.id)) {
        const offsetAngle = angle + (entIdx - (extraEntities.length - 1) / 2) * 0.24;
        const outerRx = Math.min(405, radiusX + 155);
        const outerRy = Math.min(238, radiusY + 102);
        nodes.push({
          id: ent.id,
          label: ent.label,
          sublabel: ent.sublabel,
          kind: ent.kind,
          severity: 'info',
          status: 'open',
          source: `linked:${f.platform ?? f.type}`,
          url: ent.url,
          x: Math.round(centerX + Math.cos(offsetAngle) * outerRx),
          y: Math.round(centerY + Math.sin(offsetAngle) * outerRy),
        });
      }
      edges.push({
        id: `edge:${nodeId}->${ent.id}`,
        from: nodeId,
        to: ent.id,
        label: ent.label,
      });
    });
  });

  return { scanId: scan.id, nodes, edges };
}

function escMd(text: string | null | undefined): string {
  return (text ?? '').replaceAll('|', '\\|').replaceAll(/\r?\n/g, ' ').trim();
}

export function renderScanMarkdown(report: ScanReport, aiRun?: ScanAiRunRecord | null): string {
  const lines: string[] = [
    `# Exposure Audit Report: ${report.scan.inputValue}`,
    '',
    `- **Type:** ${report.scan.inputType}`,
    `- **Mode:** ${report.scan.mode}`,
    `- **Scanned:** ${report.scan.startedAt}`,
    `- **Findings:** ${report.findingsCount} (${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low, ${report.counts.info} info)`,
  ];

  if (aiRun) {
    lines.push(`- **AI Model:** ${escMd(aiRun.model)} (${aiRun.steps} steps, ${aiRun.toolTrace.length} tool calls)`);
    lines.push('', '## AI Investigation Summary', '', aiRun.summary.trim());
  }

  lines.push(
    '',
    '| # | Severity | Type | Value | Status | Fix Step | Risk Note |',
    '|---|---|---|---|---|---|---|',
  );

  for (const f of report.findings) {
    lines.push(
      `| ${f.rank} | ${f.severity} | ${escMd(f.type)} | ${escMd(f.value)} | ${f.status} | ${escMd(f.fixStep)} | ${escMd(f.riskNote)} |`,
    );
  }

  if (aiRun && aiRun.toolTrace.length > 0) {
    lines.push('', '## AI Tool Trace (Full Log)', '');
    for (const entry of aiRun.toolTrace) {
      lines.push(
        `### Step ${entry.step} · \`${entry.tool}\` (${entry.ok ? 'ok' : 'warn'}, ${entry.durationMs}ms)`,
        '',
        `Summary: ${escMd(entry.summary)}`,
        '',
        '**Arguments:**',
        '```json',
        JSON.stringify(entry.args, null, 2),
        '```',
        '',
        '**Result:**',
        '```json',
        entry.resultPreview,
        '```',
        '',
      );
    }
  }

  return `${lines.join('\n')}\n`;
}
