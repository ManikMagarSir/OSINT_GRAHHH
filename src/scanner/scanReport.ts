import type { FindingSeverity } from '../gateway/types';
import { getFixStep } from '../gateway/report';
import type { ScanAiRunRecord, ScanRecord, StoredFinding } from './sqliteStore';

const EXTRA_FIX_STEPS: Record<string, string> = {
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
};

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
    const fixStep = f.fixStep?.trim() || EXTRA_FIX_STEPS[f.type] || getFixStep(f.type, f.status);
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
  if (lower.startsWith('username_') || lower.startsWith('email_gravatar') || lower === 'domain_site_profile') {
    return 'profile';
  }
  if (lower.startsWith('tls_')) return 'tls';
  if (lower.startsWith('http_')) return 'http';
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
  const centerX = 420;
  const centerY = 230;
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
    const radiusX = count > 12 ? 310 : count > 6 ? 275 : 230;
    const radiusY = count > 12 ? 178 : count > 6 ? 158 : 138;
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
