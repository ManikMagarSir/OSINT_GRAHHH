import { detectScanInput, isPrivateIpLiteral } from '../shared/detect';
import { fetchWithTimeout, safePublicUrl } from './emailAndUsername';
import type { InstantFindingCandidate } from './store';

const DOMAIN_REGEX = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;

export type WaybackCategory = 'leaked_file' | 'snapshot';

export interface WaybackEntry {
  url: string;
  snapshotUrl: string;
  timestamp: string;
  archivedAt: string;
  statusCode: string;
  mimeType: string;
  category: WaybackCategory;
  leakedReason: string | null;
  riskLevel: 'high' | 'medium' | 'info';
  platform: string | null;
}

export interface WaybackDiscoveryResult {
  target: string;
  targetType: 'domain' | 'username';
  status: 'ok' | 'unknown';
  totalReturned: number;
  leakedCount: number;
  snapshotCount: number;
  entries: WaybackEntry[];
  leakedFiles: WaybackEntry[];
  archivedSnapshots: WaybackEntry[];
  checkedPrefixes: string[];
  error?: string;
}

const HIGH_RISK_LEAK_RULES: Array<{ pattern: RegExp; reason: string }> = [
  { pattern: /(?:^|\/)\.env(?:\.[^/?#]+)?(?:[?#]|$)/i, reason: 'Environment / secret config file (.env)' },
  { pattern: /(?:^|\/)\.git(?:\/|$)/i, reason: 'Exposed Git repository metadata (.git)' },
  {
    pattern: /(?:wp-config|credentials|id_rsa|id_ed25519|\.pem\b|\.key\b|\.htpasswd|\.p12\b)/i,
    reason: 'Credentials or private key artifact',
  },
  { pattern: /(?:\.sql(?:\.gz|\.bz2|\.zip)?\b|database[_-]?dump|db[_-]?dump)/i, reason: 'SQL / database dump' },
  { pattern: /(?:secret|token|apikey|api[_-]key|private[_-]key)/i, reason: 'Secret or token artifact in URL' },
];

const MEDIUM_RISK_LEAK_RULES: Array<{ pattern: RegExp; reason: string }> = [
  {
    pattern: /(?:\.bak\b|\.old\b|\.orig\b|\.swp\b|\.zip\b|\.tar(?:\.gz)?\b|\.tgz\b|\/backup)/i,
    reason: 'Backup or archive file',
  },
  {
    pattern: /(?:config\.(?:json|ya?ml|php|js|ts|xml|ini|toml)|\.ya?ml\b|\.htaccess)/i,
    reason: 'Configuration file',
  },
  {
    pattern: /(?:phpinfo|swagger|openapi|\/graphql|\/debug\b|\/admin\b|server-status|\/\.ds_store)/i,
    reason: 'Admin, debug, or API specification endpoint',
  },
];

export function classifyWaybackUrl(url: string): {
  category: WaybackCategory;
  leakedReason: string | null;
  riskLevel: 'high' | 'medium' | 'info';
} {
  for (const rule of HIGH_RISK_LEAK_RULES) {
    if (rule.pattern.test(url)) {
      return { category: 'leaked_file', leakedReason: rule.reason, riskLevel: 'high' };
    }
  }
  for (const rule of MEDIUM_RISK_LEAK_RULES) {
    if (rule.pattern.test(url)) {
      return { category: 'leaked_file', leakedReason: rule.reason, riskLevel: 'medium' };
    }
  }
  return { category: 'snapshot', leakedReason: null, riskLevel: 'info' };
}

export function formatWaybackTimestamp(rawTimestamp: string): string {
  const digits = rawTimestamp.replace(/\D/g, '');
  if (digits.length >= 12) {
    return `${digits.slice(0, 4)}-${digits.slice(4, 6)}-${digits.slice(6, 8)} ${digits.slice(8, 10)}:${digits.slice(10, 12)} UTC`;
  }
  if (digits.length >= 8) {
    return `${digits.slice(0, 4)}-${digits.slice(4, 6)}-${digits.slice(6, 8)}`;
  }
  return rawTimestamp || 'unknown';
}

export function buildWaybackSnapshotUrl(timestamp: string, originalUrl: string): string | null {
  const safeOriginal = safePublicUrl(originalUrl);
  if (!safeOriginal) return null;
  const digits = timestamp.replace(/\D/g, '').slice(0, 14);
  const tsPart = digits.length >= 4 ? digits : '*';
  return `https://web.archive.org/web/${tsPart}/${safeOriginal}`;
}

export function parseWaybackCdxRows(body: string, platform: string | null = null): WaybackEntry[] {
  let rows: unknown;
  try {
    rows = JSON.parse(body);
  } catch {
    return [];
  }
  if (!Array.isArray(rows) || rows.length <= 1) return [];

  const dedup = new Map<string, WaybackEntry>();
  for (const row of rows.slice(1)) {
    if (!Array.isArray(row)) continue;
    const rawUrl = String(row[0] ?? '').trim();
    const timestamp = String(row[1] ?? '').replace(/\D/g, '').slice(0, 14);
    const statusCode = String(row[2] ?? '').trim();
    const mimeType = String(row[3] ?? '').trim();

    const safeUrl = safePublicUrl(rawUrl);
    if (!safeUrl) continue;
    const snapshotUrl = buildWaybackSnapshotUrl(timestamp, safeUrl);
    if (!snapshotUrl) continue;

    const classification = classifyWaybackUrl(safeUrl);
    const key = safeUrl.toLowerCase();
    const candidate: WaybackEntry = {
      url: safeUrl,
      snapshotUrl,
      timestamp,
      archivedAt: formatWaybackTimestamp(timestamp),
      statusCode,
      mimeType,
      category: classification.category,
      leakedReason: classification.leakedReason,
      riskLevel: classification.riskLevel,
      platform,
    };

    const existing = dedup.get(key);
    if (!existing || candidate.timestamp > existing.timestamp) {
      dedup.set(key, candidate);
    }
  }
  return Array.from(dedup.values());
}

function validateDomainTarget(raw: string): string {
  let candidate = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (/^https?:\/\//i.test(candidate)) {
    candidate = new URL(candidate).hostname.toLowerCase().replace(/\.+$/, '');
  }
  if (isPrivateIpLiteral(candidate) || candidate === 'metadata.google.internal') {
    throw new Error('Private, loopback, or metadata hosts are blocked.');
  }
  if (!DOMAIN_REGEX.test(candidate)) {
    throw new Error(`Invalid public domain: "${raw}"`);
  }
  return candidate;
}

function buildUsernamePrefixes(handle: string): Array<{ platform: string; urlPattern: string }> {
  const enc = encodeURIComponent(handle);
  return [
    { platform: 'github', urlPattern: `github.com/${enc}/*` },
    { platform: 'gist', urlPattern: `gist.github.com/${enc}/*` },
    { platform: 'gitlab', urlPattern: `gitlab.com/${enc}/*` },
    { platform: 'github-pages', urlPattern: `${enc}.github.io/*` },
    { platform: 'devto', urlPattern: `dev.to/${enc}/*` },
    { platform: 'medium', urlPattern: `medium.com/@${enc}/*` },
    { platform: 'reddit', urlPattern: `www.reddit.com/user/${enc}/*` },
    { platform: 'keybase', urlPattern: `keybase.io/${enc}/*` },
  ];
}

async function runPool<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  async function next(): Promise<void> {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await worker(items[idx]);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, () => next()),
  );
  return results;
}

export async function discoverWaybackArchive(options: {
  target: string;
  type?: 'domain' | 'username';
  limit?: number;
  fetchImpl?: typeof fetch;
}): Promise<WaybackDiscoveryResult> {
  const rawTarget = options.target.trim();
  if (!rawTarget) {
    throw new Error('Provide a domain or username to search Wayback Machine.');
  }

  let targetType: 'domain' | 'username';
  let normalizedTarget: string;

  if (options.type === 'domain') {
    targetType = 'domain';
    normalizedTarget = validateDomainTarget(rawTarget);
  } else if (options.type === 'username') {
    const clean = rawTarget.replace(/^@+/, '');
    if (!USERNAME_REGEX.test(clean)) {
      throw new Error(`Invalid username: "${rawTarget}"`);
    }
    targetType = 'username';
    normalizedTarget = clean;
  } else {
    const detected = detectScanInput(rawTarget);
    if (detected.type === 'domain') {
      targetType = 'domain';
      normalizedTarget = detected.value;
    } else if (detected.type === 'username') {
      targetType = 'username';
      normalizedTarget = detected.value;
    } else if (detected.type === 'email') {
      const emailDomain = detected.value.split('@')[1];
      targetType = 'domain';
      normalizedTarget = validateDomainTarget(emailDomain);
    } else {
      throw new Error('Wayback Machine discovery supports domain or username targets.');
    }
  }

  const limit = Math.min(Math.max(options.limit ?? 120, 20), 150);

  if (targetType === 'domain') {
    const urlPattern = `*.${normalizedTarget}/*`;
    const cdxUrl =
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(urlPattern)}` +
      `&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=${limit}`;
    try {
      const res = await fetchWithTimeout(cdxUrl, 'GET', {
        accept: 'application/json',
        timeoutMs: 8500,
        maxBytes: 524_288,
        fetchImpl: options.fetchImpl,
      });
      if (res.status !== 200) {
        return {
          target: normalizedTarget,
          targetType,
          status: 'unknown',
          totalReturned: 0,
          leakedCount: 0,
          snapshotCount: 0,
          entries: [],
          leakedFiles: [],
          archivedSnapshots: [],
          checkedPrefixes: [urlPattern],
          error: `Wayback CDX returned HTTP ${res.status} (unknown)`,
        };
      }
      const entries = parseWaybackCdxRows(res.body, null).sort(compareWaybackEntries);
      const leakedFiles = entries.filter((e) => e.category === 'leaked_file');
      const archivedSnapshots = entries.filter((e) => e.category === 'snapshot');
      return {
        target: normalizedTarget,
        targetType,
        status: 'ok',
        totalReturned: entries.length,
        leakedCount: leakedFiles.length,
        snapshotCount: archivedSnapshots.length,
        entries,
        leakedFiles,
        archivedSnapshots,
        checkedPrefixes: [urlPattern],
      };
    } catch (err) {
      return {
        target: normalizedTarget,
        targetType,
        status: 'unknown',
        totalReturned: 0,
        leakedCount: 0,
        snapshotCount: 0,
        entries: [],
        leakedFiles: [],
        archivedSnapshots: [],
        checkedPrefixes: [urlPattern],
        error: `Wayback lookup unavailable (${err instanceof Error ? err.message : 'timeout'})`,
      };
    }
  }

  // Username historical URL discovery across public profile/code prefixes.
  const prefixes = buildUsernamePrefixes(normalizedTarget);
  const perPrefixLimit = Math.min(Math.max(Math.floor(limit / prefixes.length), 12), 30);

  const probeResults = await runPool(prefixes, 4, async (item) => {
    const cdxUrl =
      `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(item.urlPattern)}` +
      `&output=json&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&limit=${perPrefixLimit}`;
    try {
      const res = await fetchWithTimeout(cdxUrl, 'GET', {
        accept: 'application/json',
        timeoutMs: 6000,
        maxBytes: 262_144,
        fetchImpl: options.fetchImpl,
      });
      if (res.status !== 200) {
        return { ok: false, status: res.status, entries: [] as WaybackEntry[] };
      }
      return { ok: true, status: 200, entries: parseWaybackCdxRows(res.body, item.platform) };
    } catch {
      return { ok: false, status: 0, entries: [] as WaybackEntry[] };
    }
  });

  const anyOk = probeResults.some((r) => r.ok);
  const mergedMap = new Map<string, WaybackEntry>();
  for (const r of probeResults) {
    for (const e of r.entries) {
      const key = e.url.toLowerCase();
      const existing = mergedMap.get(key);
      if (!existing || e.timestamp > existing.timestamp) {
        mergedMap.set(key, e);
      }
    }
  }

  const entries = Array.from(mergedMap.values()).sort(compareWaybackEntries).slice(0, limit);
  const leakedFiles = entries.filter((e) => e.category === 'leaked_file');
  const archivedSnapshots = entries.filter((e) => e.category === 'snapshot');

  if (!anyOk) {
    return {
      target: normalizedTarget,
      targetType,
      status: 'unknown',
      totalReturned: 0,
      leakedCount: 0,
      snapshotCount: 0,
      entries: [],
      leakedFiles: [],
      archivedSnapshots: [],
      checkedPrefixes: prefixes.map((p) => p.urlPattern),
      error: 'Wayback Machine CDX blocked or timed out for all username prefixes (unknown).',
    };
  }

  return {
    target: normalizedTarget,
    targetType,
    status: 'ok',
    totalReturned: entries.length,
    leakedCount: leakedFiles.length,
    snapshotCount: archivedSnapshots.length,
    entries,
    leakedFiles,
    archivedSnapshots,
    checkedPrefixes: prefixes.map((p) => p.urlPattern),
  };
}

function compareWaybackEntries(a: WaybackEntry, b: WaybackEntry): number {
  const rank = (e: WaybackEntry): number => {
    if (e.riskLevel === 'high') return 0;
    if (e.riskLevel === 'medium') return 1;
    return 2;
  };
  const rDiff = rank(a) - rank(b);
  if (rDiff !== 0) return rDiff;
  return b.timestamp.localeCompare(a.timestamp);
}

export function toWaybackFindingCandidates(
  result: WaybackDiscoveryResult,
): InstantFindingCandidate[] {
  if (result.status === 'unknown') {
    return [
      {
        type: 'wayback_check_unknown',
        value: result.error || `Wayback Machine CDX unavailable for ${result.target} (unknown)`,
        source: 'scanner:wayback_cdx',
        confidence: 'unknown',
        severity: 'info',
        status: 'unknown',
        platform: 'wayback',
      },
    ];
  }

  if (result.totalReturned === 0) {
    return [];
  }

  const findings: InstantFindingCandidate[] = [];

  for (const hit of result.leakedFiles.slice(0, 10)) {
    findings.push({
      type: 'wayback_leaked_file',
      value: hit.url,
      source: 'scanner:wayback_cdx',
      confidence: 'medium',
      severity: hit.riskLevel === 'high' ? 'high' : 'medium',
      status: 'open',
      platform: 'wayback',
      url: hit.snapshotUrl,
      evidence: `${hit.leakedReason ?? 'Sensitive path'} · archived ${hit.archivedAt} (HTTP ${hit.statusCode || '?'}, ${hit.mimeType || 'unknown'})`,
      fixStep:
        'Open the Wayback snapshot to verify whether secrets, credentials, or internal data were exposed; rotate any leaked secrets and purge sensitive artifacts.',
      metadata: {
        displayName: hit.leakedReason ?? 'Archived sensitive file',
        bio: `Historical ${hit.platform ? `${hit.platform} ` : ''}URL captured on ${hit.archivedAt}. Click Inspect to extract snapshot contents.`,
        website: hit.url,
        joinedAt: hit.archivedAt,
        stats: [
          { label: 'HTTP', value: hit.statusCode || '—' },
          { label: 'Category', value: 'Leaked file' },
        ],
        links: [
          { label: 'Wayback Snapshot', url: hit.snapshotUrl },
          { label: 'Original URL', url: hit.url },
        ],
      },
    });
  }

  for (const snap of result.archivedSnapshots.slice(0, 6)) {
    findings.push({
      type: 'wayback_archived_page',
      value: snap.url,
      source: 'scanner:wayback_cdx',
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: 'wayback',
      url: snap.snapshotUrl,
      evidence: `Archived web snapshot from ${snap.archivedAt} (HTTP ${snap.statusCode || '?'}, ${snap.mimeType || 'text/html'})`,
      fixStep:
        'Inspect archived snapshot for forgotten contact emails, phone numbers, deprecated endpoints, or historical metadata.',
      metadata: {
        displayName: snap.platform ? `Wayback (${snap.platform})` : 'Wayback Snapshot',
        bio: `Historical snapshot archived ${snap.archivedAt}. Click Inspect to extract archived emails, phones, and links.`,
        website: snap.url,
        joinedAt: snap.archivedAt,
        stats: [
          { label: 'HTTP', value: snap.statusCode || '—' },
          { label: 'Archived', value: snap.archivedAt.slice(0, 10) },
        ],
        links: [
          { label: 'Wayback Snapshot', url: snap.snapshotUrl },
          { label: 'Original URL', url: snap.url },
        ],
      },
    });
  }

  return findings;
}
