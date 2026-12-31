import type { ScanInputType } from './shared/detect';

export interface ScanSummary {
  totalCount: number;
  newCount: number;
  persistedCount: number;
  resolvedCount: number;
}

export interface CaseRecord {
  id: string;
  title: string;
  rootTarget: string;
  rootType: ScanInputType;
  createdAt: string;
  updatedAt: string;
}

export interface CaseListItem extends CaseRecord {
  scanCount: number;
  targetCount: number;
}

export interface ScanRecord {
  id: string;
  caseId: string | null;
  inputValue: string;
  inputType: ScanInputType;
  mode: 'passive' | 'ai';
  status: 'running' | 'completed' | 'failed';
  summary: ScanSummary | null;
  error: string | null;
  startedAt: string;
  finishedAt: string | null;
}

export interface FindingMetadata {
  displayName?: string | null;
  bio?: string | null;
  location?: string | null;
  company?: string | null;
  website?: string | null;
  joinedAt?: string | null;
  pageTitle?: string | null;
  pageDescription?: string | null;
  faviconUrl?: string | null;
  stats?: Array<{ label: string; value: string | number }>;
  links?: Array<{ label: string; url: string }>;
  emails?: string[];
  repos?: Array<{
    name: string;
    description?: string | null;
    language?: string | null;
    stars?: number;
    url?: string | null;
  }>;
}

export interface OsintInspectResult {
  ok: boolean;
  kind: 'github' | 'profile' | 'email' | 'domain' | 'phone' | 'wayback' | 'url' | 'ip';
  title: string;
  subtitle: string | null;
  imageUrl: string | null;
  url: string | null;
  summary: string;
  details: Array<{ label: string; value: string }>;
  stats: Array<{ label: string; value: string | number }>;
  links: Array<{ label: string; url: string }>;
  emails: Array<{ email: string; context?: string }>;
  repos: Array<{
    name: string;
    description: string | null;
    language: string | null;
    stars: number;
    url: string | null;
  }>;
  highlights: Array<{ label: string; items: string[] }>;
  pivots: Array<{ label: string; value: string; type: ScanInputType }>;
  error?: string;
}

export interface RankedScanFinding {
  id: string;
  scanId: string;
  inputValue: string;
  inputType: ScanInputType;
  type: string;
  value: string;
  source: string;
  confidence: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'open' | 'accepted' | 'fixed' | 'unknown' | 'unconfirmed';
  platform: string | null;
  url: string | null;
  imageUrl: string | null;
  metadata: FindingMetadata | null;
  evidence: string | null;
  riskNote: string | null;
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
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

export interface ScanGraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: 'target' | 'dns' | 'mail' | 'tls' | 'http' | 'policy' | 'profile' | 'other';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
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

export interface AiToolTraceEntry {
  step: number;
  tool: string;
  args: Record<string, unknown>;
  ok: boolean;
  summary: string;
  durationMs: number;
  resultPreview: string;
}

export interface ScanAiRun {
  scanId: string;
  model: string;
  baseUrl: string;
  summary: string;
  toolTrace: AiToolTraceEntry[];
  steps: number;
  createdAt: string;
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
  targets: Array<{ inputValue: string; inputType: ScanInputType; scanCount: number; latestScanId: string }>;
  findings: RankedScanFinding[];
  aiRuns: ScanAiRun[];
}

export interface CaseDossierPayload {
  caseRecord: CaseRecord;
  scans: ScanRecord[];
  report: CaseReport;
  graph: ScanGraph;
  aiRuns: ScanAiRun[];
}

export interface ScanPayload {
  scan: ScanRecord;
  report: ScanReport;
  graph: ScanGraph;
  ai: ScanAiRun | null;
  caseDossier?: CaseDossierPayload | null;
}

export interface AiConfigView {
  configured: boolean;
  baseUrl: string;
  model: string;
  hasApiKey: boolean;
  apiKeyPreview: string | null;
  allowLocalBaseUrl: boolean;
  updatedAt: string | null;
  toolCount: number;
}

export interface OsintToolInfo {
  name: string;
  category: 'dns' | 'network' | 'identity' | 'web' | 'report';
  description: string;
  parameters: {
    properties?: Record<string, { type?: string; description?: string; enum?: string[] }>;
    required?: string[];
  };
}

export interface WaybackEntry {
  url: string;
  snapshotUrl: string;
  timestamp: string;
  archivedAt: string;
  statusCode: string;
  mimeType: string;
  category: 'leaked_file' | 'snapshot';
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

async function request<T>(path: string, options: { method?: string; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  if (res.status === 204) {
    return undefined as T;
  }
  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    throw new Error('Scanner API did not return JSON. Make sure the local server is running.');
  }
  const data = (await res.json()) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(typeof data.error === 'string' ? data.error : `Request failed (${res.status}).`);
  }
  return data as T;
}

export interface AiStreamCallbacks {
  onStart?: (data: { scanId: string; inputType: ScanInputType; inputValue: string; model: string }) => void;
  onStep?: (data: { step: number; maxSteps: number; phase: 'thinking' | 'tool' }) => void;
  onToolStart?: (data: { step: number; tool: string; args: Record<string, unknown> }) => void;
  onToolResult?: (data: { entry: AiToolTraceEntry }) => void;
  onFinding?: (data: { finding: { type: string; value: string; severity: string; status: string } }) => void;
}

export const scanApi = {
  runScan: (input: string, type?: ScanInputType, caseId?: string | null) =>
    request<ScanPayload>('/api/scan', {
      method: 'POST',
      body: { input, ...(type ? { type } : {}), ...(caseId ? { caseId } : {}) },
    }),
  runAiScan: (input: string, type?: ScanInputType, caseId?: string | null) =>
    request<ScanPayload>('/api/ai/scan', {
      method: 'POST',
      body: { input, ...(type ? { type } : {}), ...(caseId ? { caseId } : {}) },
    }),
  runAiScanStream: async (
    input: string,
    type: ScanInputType | undefined,
    callbacks: AiStreamCallbacks,
    signal?: AbortSignal,
    caseId?: string | null,
  ): Promise<ScanPayload> => {
    const res = await fetch('/api/ai/scan/stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input, ...(type ? { type } : {}), ...(caseId ? { caseId } : {}) }),
      signal,
    });
    if (!res.ok) {
      const contentType = res.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        const data = (await res.json()) as { error?: string };
        throw new Error(data.error || `AI scan failed (${res.status}).`);
      }
      throw new Error(`AI scan failed (${res.status}).`);
    }
    if (!res.body) {
      throw new Error('Streaming response body unavailable.');
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let finalPayload: ScanPayload | null = null;
    let streamError: string | null = null;

    const handleChunk = (block: string) => {
      const lines = block.split('\n');
      let eventName = 'message';
      const dataLines: string[] = [];
      for (const line of lines) {
        if (!line || line.startsWith(':')) continue;
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trim());
        }
      }
      if (dataLines.length === 0) return;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(dataLines.join('\n')) as Record<string, unknown>;
      } catch {
        return;
      }
      if (eventName === 'start') {
        callbacks.onStart?.(parsed as Parameters<NonNullable<AiStreamCallbacks['onStart']>>[0]);
      } else if (eventName === 'step') {
        callbacks.onStep?.(parsed as Parameters<NonNullable<AiStreamCallbacks['onStep']>>[0]);
      } else if (eventName === 'tool_start') {
        callbacks.onToolStart?.(parsed as Parameters<NonNullable<AiStreamCallbacks['onToolStart']>>[0]);
      } else if (eventName === 'tool_result') {
        callbacks.onToolResult?.(parsed as Parameters<NonNullable<AiStreamCallbacks['onToolResult']>>[0]);
      } else if (eventName === 'finding') {
        callbacks.onFinding?.(parsed as Parameters<NonNullable<AiStreamCallbacks['onFinding']>>[0]);
      } else if (eventName === 'done') {
        finalPayload = parsed as unknown as ScanPayload;
      } else if (eventName === 'error') {
        streamError = typeof parsed.error === 'string' ? parsed.error : 'AI scan failed.';
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
      const blocks = buffer.split('\n\n');
      buffer = blocks.pop() ?? '';
      for (const block of blocks) {
        if (block.trim()) handleChunk(block);
      }
    }
    if (buffer.trim()) {
      handleChunk(buffer);
    }
    if (streamError) {
      throw new Error(streamError);
    }
    if (!finalPayload) {
      throw new Error('AI stream closed before returning results.');
    }
    return finalPayload;
  },
  listScans: (limit = 50) => request<{ scans: ScanRecord[] }>(`/api/scans?limit=${limit}`),
  getScan: (id: string) => request<ScanPayload>(`/api/scans/${encodeURIComponent(id)}`),
  deleteScan: (id: string) => request<void>(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listCases: (limit = 50) => request<{ cases: CaseListItem[] }>(`/api/cases?limit=${limit}`),
  getCase: (id: string) => request<CaseDossierPayload>(`/api/cases/${encodeURIComponent(id)}`),
  deleteCase: (id: string) => request<void>(`/api/cases/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  triageFinding: (id: string, status: 'open' | 'accepted' | 'fixed', riskNote: string | null) =>
    request<{ finding: RankedScanFinding }>(`/api/findings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: { status, riskNote },
    }),
  getMarkdownReport: async (id: string): Promise<string> => {
    const res = await fetch(`/api/scans/${encodeURIComponent(id)}/report?format=markdown`);
    if (!res.ok) {
      throw new Error(`Markdown export failed (${res.status}).`);
    }
    return res.text();
  },
  getJsonReport: async (id: string): Promise<string> => {
    const res = await fetch(`/api/scans/${encodeURIComponent(id)}/report?format=json&download=1`);
    if (!res.ok) {
      throw new Error(`JSON export failed (${res.status}).`);
    }
    return res.text();
  },
  getHtmlReport: async (id: string): Promise<string> => {
    const res = await fetch(`/api/scans/${encodeURIComponent(id)}/report?format=html&download=1`);
    if (!res.ok) {
      throw new Error(`HTML dossier export failed (${res.status}).`);
    }
    return res.text();
  },
  getCaseMarkdownReport: async (caseId: string): Promise<string> => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/report?format=markdown`);
    if (!res.ok) {
      throw new Error(`Dossier Markdown export failed (${res.status}).`);
    }
    return res.text();
  },
  getCaseJsonReport: async (caseId: string): Promise<string> => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/report?format=json&download=1`);
    if (!res.ok) {
      throw new Error(`Dossier JSON export failed (${res.status}).`);
    }
    return res.text();
  },
  getCaseHtmlReport: async (caseId: string): Promise<string> => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/report?format=html&download=1`);
    if (!res.ok) {
      throw new Error(`Dossier HTML export failed (${res.status}).`);
    }
    return res.text();
  },
  getAiConfig: () => request<AiConfigView>('/api/ai/config'),
  saveAiConfig: (payload: { baseUrl: string; model: string; apiKey?: string; clearApiKey?: boolean }) =>
    request<AiConfigView>('/api/ai/config', { method: 'PUT', body: payload }),
  deleteAiConfig: () => request<AiConfigView>('/api/ai/config', { method: 'DELETE' }),
  testAiConnection: (payload: { baseUrl: string; model: string; apiKey?: string }) =>
    request<{ ok: boolean; models: string[]; message: string }>('/api/ai/test', {
      method: 'POST',
      body: payload,
    }),
  listAiTools: () => request<{ tools: OsintToolInfo[] }>('/api/ai/tools'),
  getHealth: () => request<{ status: string; storage: 'sqlite' | 'postgres' }>('/healthz'),
  discoverWayback: (input: string, type?: 'domain' | 'username', limit = 120) =>
    request<WaybackDiscoveryResult>('/api/wayback/discover', {
      method: 'POST',
      body: type ? { input, type, limit } : { input, limit },
    }),
  inspectEntity: (payload: {
    platform?: string | null;
    inputType?: ScanInputType | null;
    value?: string | null;
    url?: string | null;
  }) => request<OsintInspectResult>('/api/osint/inspect', { method: 'POST', body: payload }),
};
