import type { FindingSeverity, FindingStatus } from './types';
import type { CaseRecord, ScanAiRunRecord, ScanRecord, StoredFinding } from './store';

const FIX_STEPS: Record<string, string> = {
  tls_expired:
    'Renew and deploy a valid TLS certificate immediately, and verify automated renewal (for example, ACME/Certbot) runs before expiry.',
  tls_expiring_soon:
    'Renew the TLS certificate before it expires and verify automated certificate rotation and monitoring are active.',
  tls_cert_untrusted:
    'Replace the untrusted or mismatched certificate with one issued by a public CA covering the exact hostname, and include the full certificate chain.',
  tls_legacy_protocol:
    'Disable TLS 1.0/1.1 (and SSLv3) on the server or load balancer and allow only TLS 1.2 and TLS 1.3.',
  tls_san_domains:
    'Review Subject Alternative Names (SANs) exposed on the TLS certificate to verify all co-hosted or legacy hostnames are intentional.',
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
  email_breach_none: 'No historical breach records were listed in public breach metadata catalogs for this address.',
  email_breach_unknown:
    'Public breach metadata APIs were rate-limited or unreachable — check haveibeenpwned.com directly or retry later.',
  breach_record_exposed:
    'Rotate passwords on this service immediately if still reused, enable MFA, and audit any exposed data classes listed in the breach catalog.',
  paste_leak_mention:
    'Review the public paste URL for unintended secrets, credentials, or internal notes; rotate exposed tokens and request paste removal where supported.',
  username_profile_found:
    'Confirm whether this public profile belongs to you. If unused, delete it or remove identifying links/metadata; if unwanted impersonation, report it to the platform.',
  username_check_unknown:
    'Platform blocked or timed out the automated request. Open the profile URL manually in a browser to verify.',
  username_no_matches: 'No action needed for the checked platforms.',
  domain_site_profile: 'Public homepage metadata and preview image retrieved passively via HTTP(S).',
  domain_favicon_hash:
    'Shodan favicon MurmurHash3 fingerprint computed passively for infrastructure correlation across co-hosted services.',
  ip_profile_intel: 'Confirm ownership, ASN allocation, reverse DNS (PTR), and geolocation for this public IP.',
  ip_open_ports:
    'Verify every exposed TCP/UDP port is strictly required and protected behind firewall allowlists or authentication.',
  ip_known_cve:
    'Patch affected services or restrict external access; Shodan InternetDB flags CVE candidates associated with banners seen on this IP.',
  ip_shodan_unknown:
    'Shodan InternetDB lookup was unavailable or rate-limited — re-run later to check open ports and CVE tags.',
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

export interface CaseReport {
  caseRecord: CaseRecord;
  generatedAt: string;
  scansCount: number;
  targetsCount: number;
  findingsCount: number;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  scans: ScanRecord[];
  targets: Array<{ inputValue: string; inputType: ScanRecord['inputType']; scanCount: number; latestScanId: string }>;
  findings: RankedScanFinding[];
  aiRuns: ScanAiRunRecord[];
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

function rankAndCountFindings(findings: StoredFinding[]): {
  counts: ScanReport['counts'];
  ranked: RankedScanFinding[];
} {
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

  return { counts, ranked };
}

export function buildScanReport(scan: ScanRecord, findings: StoredFinding[], now: Date = new Date()): ScanReport {
  const { counts, ranked } = rankAndCountFindings(findings);
  return {
    scan,
    generatedAt: now.toISOString(),
    findingsCount: ranked.length,
    counts,
    findings: ranked,
  };
}

export function buildCaseReport(
  caseRecord: CaseRecord,
  scans: ScanRecord[],
  findings: StoredFinding[],
  aiRuns: ScanAiRunRecord[],
  now: Date = new Date(),
): CaseReport {
  const targetMap = new Map<
    string,
    { inputValue: string; inputType: ScanRecord['inputType']; scanCount: number; latestScanId: string }
  >();
  for (const s of scans) {
    const key = `${s.inputType}:${s.inputValue.toLowerCase()}`;
    const existing = targetMap.get(key);
    if (existing) {
      existing.scanCount += 1;
      existing.latestScanId = s.id;
    } else {
      targetMap.set(key, {
        inputValue: s.inputValue,
        inputType: s.inputType,
        scanCount: 1,
        latestScanId: s.id,
      });
    }
  }

  // Deduplicate identical findings repeated across rescans within the same case.
  const deduped = new Map<string, StoredFinding>();
  for (const f of findings) {
    const key = `${f.inputType}:${f.inputValue.toLowerCase()}::${f.type.toLowerCase()}::${(f.platform ?? '').toLowerCase()}::${f.value.toLowerCase()}`;
    const existing = deduped.get(key);
    if (!existing) {
      deduped.set(key, f);
    } else {
      const incomingRank = (STATUS_ORDER[f.status] ?? 9) * 10 + (SEVERITY_ORDER[f.severity] ?? 9);
      const existingRank = (STATUS_ORDER[existing.status] ?? 9) * 10 + (SEVERITY_ORDER[existing.severity] ?? 9);
      if (incomingRank < existingRank || f.lastSeen > existing.lastSeen) {
        deduped.set(key, f);
      }
    }
  }

  const { counts, ranked } = rankAndCountFindings(Array.from(deduped.values()));

  return {
    caseRecord,
    generatedAt: now.toISOString(),
    scansCount: scans.length,
    targetsCount: targetMap.size,
    findingsCount: ranked.length,
    counts,
    scans,
    targets: Array.from(targetMap.values()),
    findings: ranked,
    aiRuns,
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
  if (lower.startsWith('http_') || lower.startsWith('wayback_') || lower === 'domain_favicon_hash') return 'http';
  if (
    lower.startsWith('dns_mx') ||
    lower.startsWith('spf_') ||
    lower.startsWith('dmarc_') ||
    lower.startsWith('dkim_') ||
    lower.startsWith('bimi_') ||
    lower.startsWith('email_') ||
    lower.startsWith('breach_') ||
    lower.startsWith('paste_')
  ) {
    return 'mail';
  }
  if (lower.startsWith('caa_') || lower.startsWith('dnssec_') || lower.startsWith('security_txt_')) {
    return 'policy';
  }
  if (lower.startsWith('dns_') || lower.startsWith('ip_')) return 'dns';
  return 'other';
}

function clampCoord(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.round(val)));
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
      source: 'store:scan',
      url: null,
      x: centerX,
      y: centerY,
    },
  ];
  const edges: ScanGraphEdge[] = [];

  // Prioritize highest-severity and metadata-rich findings (capped at 20 finding nodes to keep the SVG legible).
  const ranked = [...findings].sort((a, b) => {
    const statusDiff = (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9);
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return a.type.localeCompare(b.type);
  });
  const seenKey = new Set<string>();
  const graphFindings: StoredFinding[] = [];
  for (const f of ranked) {
    const hasLinked = Boolean(f.metadata?.emails?.length || f.metadata?.links?.length);
    const dedupKey = `${f.type}::${f.value.toLowerCase()}`;
    if (seenKey.has(dedupKey) && !hasLinked) continue;
    seenKey.add(dedupKey);
    graphFindings.push(f);
    if (graphFindings.length >= 20) break;
  }

  const innerRingCount = graphFindings.length <= 12 ? graphFindings.length : 8;
  const outerRingCount = Math.max(0, graphFindings.length - innerRingCount);

  graphFindings.forEach((f, idx) => {
    const inInner = idx < innerRingCount;
    const ringCount = inInner ? innerRingCount : outerRingCount;
    const ringIdx = inInner ? idx : idx - innerRingCount;
    const angleOffset = inInner ? 0 : Math.PI / Math.max(ringCount, 1);
    const angle = (2 * Math.PI * ringIdx) / Math.max(ringCount, 1) - Math.PI / 2 + angleOffset;
    const radiusX = inInner ? (ringCount <= 6 ? 215 : 245) : 385;
    const radiusY = inInner ? (ringCount <= 6 ? 120 : 138) : 225;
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
      x: clampCoord(centerX + Math.cos(angle) * radiusX, 78, 882),
      y: clampCoord(centerY + Math.sin(angle) * radiusY, 30, 530),
    });

    edges.push({
      id: `edge:${rootId}->${nodeId}`,
      from: rootId,
      to: nodeId,
      label,
    });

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
        const offsetAngle = angle + (entIdx - (extraEntities.length - 1) / 2) * 0.42;
        const outerRx = Math.min(410, radiusX + 145);
        const outerRy = Math.min(238, radiusY + 95);
        nodes.push({
          id: ent.id,
          label: ent.label,
          sublabel: ent.sublabel,
          kind: ent.kind,
          severity: 'info',
          status: 'open',
          source: `linked:${f.platform ?? f.type}`,
          url: ent.url,
          x: clampCoord(centerX + Math.cos(offsetAngle) * outerRx, 82, 878),
          y: clampCoord(centerY + Math.sin(offsetAngle) * outerRy, 34, 526),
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

  // Gentle bounding-box relaxation pass so non-target boxes do not collide.
  const minW = 148;
  const minH = 50;
  for (let pass = 0; pass < 14; pass += 1) {
    for (let i = 1; i < nodes.length; i += 1) {
      for (let j = i + 1; j < nodes.length; j += 1) {
        const a = nodes[i];
        const b = nodes[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const overlapX = minW - Math.abs(dx);
        const overlapY = minH - Math.abs(dy);
        if (overlapX > 0 && overlapY > 0) {
          if (overlapY <= overlapX) {
            const shift = (overlapY / 2 + 2) * (dy >= 0 ? 1 : -1);
            a.y = clampCoord(a.y - shift, 28, 532);
            b.y = clampCoord(b.y + shift, 28, 532);
          } else {
            const shift = (overlapX / 2 + 2) * (dx >= 0 ? 1 : -1);
            a.x = clampCoord(a.x - shift, 78, 882);
            b.x = clampCoord(b.x + shift, 78, 882);
          }
        }
      }
    }
  }

  return { scanId: scan.id, nodes, edges };
}

export function buildCaseGraph(
  caseRecord: CaseRecord,
  scans: ScanRecord[],
  findings: StoredFinding[],
): ScanGraph {
  if (scans.length <= 1 && scans[0]) {
    const single = buildScanGraph(scans[0], findings);
    return { ...single, scanId: caseRecord.id };
  }

  const centerX = 480;
  const centerY = 280;
  const targetList: Array<{ key: string; inputValue: string; inputType: ScanRecord['inputType']; status: string }> = [];
  const targetKeySet = new Set<string>();
  const targetByValue = new Map<string, string>();

  for (const s of scans) {
    const normVal = s.inputValue.toLowerCase();
    const key = `target:${normVal}`;
    if (!targetKeySet.has(key)) {
      targetKeySet.add(key);
      targetList.push({ key, inputValue: s.inputValue, inputType: s.inputType, status: s.status });
      targetByValue.set(normVal, key);
    }
  }

  const nodes: ScanGraphNode[] = [];
  const edges: ScanGraphEdge[] = [];
  const edgeKeys = new Set<string>();

  const addEdge = (from: string, to: string, label: string) => {
    const k = `${from}->${to}`;
    if (edgeKeys.has(k) || from === to) return;
    edgeKeys.add(k);
    edges.push({ id: `edge:${k}`, from, to, label });
  };

  // Place each target hub cleanly on an inner orbit.
  const tCount = targetList.length;
  const hubRx = tCount === 2 ? 195 : Math.min(220, 110 + tCount * 18);
  const hubRy = tCount === 2 ? 0 : Math.min(125, 65 + tCount * 12);

  targetList.forEach((t, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(tCount, 1) - Math.PI / 2;
    const x = tCount === 1 ? centerX : clampCoord(centerX + Math.cos(angle) * hubRx, 140, 820);
    const y = tCount === 1 ? centerY : clampCoord(centerY + Math.sin(angle) * hubRy, 90, 470);
    nodes.push({
      id: t.key,
      label: t.inputValue,
      sublabel: `${t.inputType} target`,
      kind: 'target',
      severity: 'info',
      status: t.status,
      source: 'case:target',
      url: null,
      x,
      y,
    });
  });

  // Group findings by target hub and deduplicate globally so shared nodes connect hubs together.
  const findingsByTarget = new Map<string, StoredFinding[]>();
  for (const f of findings) {
    const ownerKey = `target:${f.inputValue.toLowerCase()}`;
    const list = findingsByTarget.get(ownerKey) ?? [];
    list.push(f);
    findingsByTarget.set(ownerKey, list);
  }

  const nodeMap = new Map<string, ScanGraphNode>(nodes.map((n) => [n.id, n]));

  targetList.forEach((t, tIdx) => {
    const hubNode = nodeMap.get(t.key)!;
    const hubFindings = (findingsByTarget.get(t.key) ?? []).slice(0, 14);
    const baseAngle = tCount === 1 ? -Math.PI / 2 : (2 * Math.PI * tIdx) / Math.max(tCount, 1) - Math.PI / 2;
    const span = tCount <= 2 ? Math.PI * 1.15 : (2 * Math.PI) / Math.max(tCount, 1) * 0.92;

    hubFindings.forEach((f, fIdx) => {
      const ratio = hubFindings.length <= 1 ? 0 : fIdx / (hubFindings.length - 1) - 0.5;
      const angle = baseAngle + ratio * span;
      const rx = tCount === 2 ? 175 : 145;
      const ry = tCount === 2 ? 165 : 110;

      // If finding value itself matches another scanned target in this case, link directly to that target hub!
      const normalizedVal = f.value.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
      const matchedTargetId = targetByValue.get(f.value.trim().toLowerCase()) ?? targetByValue.get(normalizedVal);
      if (matchedTargetId && matchedTargetId !== t.key) {
        addEdge(t.key, matchedTargetId, f.type);
        return;
      }

      const entityKey = `finding:${f.type.toLowerCase()}::${f.value.trim().toLowerCase()}`;
      if (!nodeMap.has(entityKey)) {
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

        const node: ScanGraphNode = {
          id: entityKey,
          label,
          sublabel: sub,
          kind: classifyScanFinding(f.type),
          severity: f.severity,
          status: f.status,
          source: f.source,
          url: f.url,
          x: clampCoord(hubNode.x + Math.cos(angle) * rx, 75, 885),
          y: clampCoord(hubNode.y + Math.sin(angle) * ry, 30, 530),
        };
        nodeMap.set(entityKey, node);
        nodes.push(node);
      }

      addEdge(t.key, entityKey, f.type);

      // Link extracted emails and cross-domain URLs; auto-merge onto scanned targets if present.
      for (const em of (f.metadata?.emails ?? []).slice(0, 2)) {
        const normEm = em.toLowerCase();
        const emailTarget = targetByValue.get(normEm);
        if (emailTarget) {
          addEdge(entityKey, emailTarget, 'email');
        } else {
          const eid = `entity:email:${normEm}`;
          if (!nodeMap.has(eid)) {
            const enode: ScanGraphNode = {
              id: eid,
              label: 'email',
              sublabel: normEm,
              kind: 'mail',
              severity: 'info',
              status: 'open',
              source: `linked:${f.platform ?? f.type}`,
              url: null,
              x: clampCoord(hubNode.x + Math.cos(angle + 0.14) * (rx + 75), 75, 885),
              y: clampCoord(hubNode.y + Math.sin(angle + 0.14) * (ry + 55), 30, 530),
            };
            nodeMap.set(eid, enode);
            nodes.push(enode);
          }
          addEdge(entityKey, eid, 'email');
        }
      }

      for (const lnk of (f.metadata?.links ?? []).slice(0, 2)) {
        try {
          const parsedUrl = new URL(lnk.url);
          const host = parsedUrl.hostname.toLowerCase();
          const hostTarget = targetByValue.get(host);
          if (hostTarget && hostTarget !== t.key) {
            addEdge(entityKey, hostTarget, lnk.label.slice(0, 18));
          }
        } catch {
          // Ignore malformed URL.
        }
      }
    });
  });

  return { scanId: caseRecord.id, nodes, edges };
}

function escMd(text: string | null | undefined): string {
  return (text ?? '').replaceAll('|', '\\|').replaceAll(/\r?\n/g, ' ').trim();
}

export function escHtml(text: string | null | undefined): string {
  return (text ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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

export function renderCaseMarkdown(caseReport: CaseReport): string {
  const lines: string[] = [
    `# Case Dossier: ${caseReport.caseRecord.title}`,
    '',
    `- **Case ID:** ${caseReport.caseRecord.id}`,
    `- **Root Target:** ${caseReport.caseRecord.rootTarget} (${caseReport.caseRecord.rootType})`,
    `- **Targets Linked:** ${caseReport.targetsCount} (${caseReport.scansCount} scan${caseReport.scansCount === 1 ? '' : 's'})`,
    `- **Generated:** ${caseReport.generatedAt}`,
    `- **Deduplicated Findings:** ${caseReport.findingsCount} (${caseReport.counts.critical} critical, ${caseReport.counts.high} high, ${caseReport.counts.medium} medium, ${caseReport.counts.low} low, ${caseReport.counts.info} info)`,
    '',
    '## Linked Targets',
    '',
    '| Target | Type | Scans |',
    '|---|---|---|',
  ];

  for (const t of caseReport.targets) {
    lines.push(`| ${escMd(t.inputValue)} | ${t.inputType} | ${t.scanCount} |`);
  }

  if (caseReport.aiRuns.length > 0) {
    lines.push('', '## AI Investigation Summaries', '');
    for (const ai of caseReport.aiRuns) {
      lines.push(`### Model ${escMd(ai.model)} (${ai.steps} steps, ${ai.toolTrace.length} tool calls)`, '', ai.summary.trim(), '');
    }
  }

  lines.push(
    '',
    '## Unified Findings',
    '',
    '| # | Target | Severity | Type | Value | Status | Fix Step |',
    '|---|---|---|---|---|---|---|',
  );

  for (const f of caseReport.findings) {
    lines.push(
      `| ${f.rank} | ${escMd(f.inputValue)} | ${f.severity} | ${escMd(f.type)} | ${escMd(f.value)} | ${f.status} | ${escMd(f.fixStep)} |`,
    );
  }

  return `${lines.join('\n')}\n`;
}

export function renderCaseHtmlDossier(caseReport: CaseReport): string {
  const targetRows = caseReport.targets
    .map(
      (t) =>
        `<tr><td><code>${escHtml(t.inputValue)}</code></td><td>${escHtml(t.inputType)}</td><td>${t.scanCount}</td></tr>`,
    )
    .join('\n');

  const aiBlocks = caseReport.aiRuns
    .map(
      (ai) =>
        `<div class="card"><strong>${escHtml(ai.model)}</strong> · ${ai.steps} steps · ${ai.toolTrace.length} tool calls<p>${escHtml(ai.summary).replaceAll('\n', '<br>')}</p></div>`,
    )
    .join('\n');

  const findingRows = caseReport.findings
    .map(
      (f) => `<tr>
<td>${f.rank}</td>
<td><span class="sev sev-${escHtml(f.severity)}">${escHtml(f.severity.toUpperCase())}</span></td>
<td><code>${escHtml(f.inputValue)}</code></td>
<td><code>${escHtml(f.type)}</code></td>
<td><code>${escHtml(f.value)}</code>${f.evidence ? `<div class="muted">${escHtml(f.evidence)}</div>` : ''}</td>
<td>${escHtml(f.status)}</td>
<td>${escHtml(f.fixStep)}</td>
</tr>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Exposure Audit Dossier — ${escHtml(caseReport.caseRecord.title)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; background: #fff; margin: 24px auto; max-width: 1020px; line-height: 1.45; font-size: 13px; }
  h1 { font-size: 22px; margin: 0 0 6px; }
  h2 { font-size: 15px; margin: 22px 0 8px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta { color: #475569; font-size: 12px; margin-bottom: 16px; }
  .kpi { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; margin: 14px 0; }
  .kpi > div { border: 1px solid #cbd5e1; padding: 8px 10px; }
  .kpi .lbl { font-size: 11px; color: #64748b; }
  .kpi .val { font-size: 18px; font-weight: 700; }
  .card { border: 1px solid #cbd5e1; background: #f8fafc; padding: 10px 12px; margin-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: #f1f5f9; font-weight: 600; font-size: 11px; text-transform: uppercase; }
  code { font-family: ui-monospace, monospace; font-size: 11.5px; }
  .muted { color: #475569; font-size: 11px; margin-top: 3px; }
  .sev { font-weight: 700; font-size: 11px; }
  .sev-critical { color: #be123c; }
  .sev-high { color: #c2410c; }
  .sev-medium { color: #b45309; }
  .sev-low { color: #0369a1; }
  .sev-info { color: #475569; }
  @media print { body { margin: 0; } tr { page-break-inside: avoid; } }
</style>
</head>
<body>
<h1>Exposure Audit — Case Dossier: ${escHtml(caseReport.caseRecord.title)}</h1>
<div class="meta">
  Case ID: <code>${escHtml(caseReport.caseRecord.id)}</code> · Root Target: <code>${escHtml(caseReport.caseRecord.rootTarget)}</code> (${escHtml(caseReport.caseRecord.rootType)}) · Generated: ${escHtml(caseReport.generatedAt)}
</div>
<div class="kpi">
  <div><div class="lbl">Targets</div><div class="val">${caseReport.targetsCount}</div></div>
  <div><div class="lbl">Scans</div><div class="val">${caseReport.scansCount}</div></div>
  <div><div class="lbl">Critical</div><div class="val sev-critical">${caseReport.counts.critical}</div></div>
  <div><div class="lbl">High</div><div class="val sev-high">${caseReport.counts.high}</div></div>
  <div><div class="lbl">Medium</div><div class="val sev-medium">${caseReport.counts.medium}</div></div>
  <div><div class="lbl">Low / Info</div><div class="val">${caseReport.counts.low + caseReport.counts.info}</div></div>
</div>
<h2>Linked Targets (${caseReport.targetsCount})</h2>
<table><thead><tr><th>Target</th><th>Type</th><th>Scans</th></tr></thead><tbody>${targetRows}</tbody></table>
${aiBlocks ? `<h2>AI Investigation Summaries</h2>${aiBlocks}` : ''}
<h2>Unified Findings (${caseReport.findingsCount})</h2>
<table>
<thead><tr><th>#</th><th>Severity</th><th>Target</th><th>Signal</th><th>Observed Value</th><th>Status</th><th>Remediation / Context</th></tr></thead>
<tbody>${findingRows}</tbody>
</table>
</body>
</html>
`;
}

export function renderScanHtmlDossier(report: ScanReport, aiRun?: ScanAiRunRecord | null): string {
  const pseudoCase: CaseRecord = {
    id: report.scan.caseId ?? report.scan.id,
    title: report.scan.inputValue,
    rootTarget: report.scan.inputValue,
    rootType: report.scan.inputType,
    createdAt: report.scan.startedAt,
    updatedAt: report.scan.finishedAt ?? report.scan.startedAt,
  };
  return renderCaseHtmlDossier({
    caseRecord: pseudoCase,
    generatedAt: report.generatedAt,
    scansCount: 1,
    targetsCount: 1,
    findingsCount: report.findingsCount,
    counts: report.counts,
    scans: [report.scan],
    targets: [
      {
        inputValue: report.scan.inputValue,
        inputType: report.scan.inputType,
        scanCount: 1,
        latestScanId: report.scan.id,
      },
    ],
    findings: report.findings,
    aiRuns: aiRun ? [aiRun] : [],
  });
}

