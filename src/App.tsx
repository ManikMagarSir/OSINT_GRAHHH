import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Download, ExternalLink, List, RefreshCw, Search, Sparkles, Square } from 'lucide-react';
import {
  scanApi,
  type AiConfigView,
  type AiToolTraceEntry,
  type OsintToolInfo,
  type RankedScanFinding,
  type ScanGraphNode,
  type ScanPayload,
  type ScanRecord,
} from './api';
import { AiSettingsView } from './components/AiSettingsView';
import { AiToolTraceView } from './components/AiToolTraceView';
import { OsintMediaCards } from './components/OsintMediaCards';
import { ScanGraphView } from './components/ScanGraphView';
import { ScanHistoryView } from './components/ScanHistoryView';
import { WaybackPanel } from './components/WaybackPanel';
import { tryDetectScanInput, type ScanInputType } from './shared/detect';

interface LiveAiState {
  step: number;
  maxSteps: number;
  phase: 'thinking' | 'tool';
  activeTool: string | null;
  activeArgs: Record<string, unknown> | null;
  trace: AiToolTraceEntry[];
  findingsCount: number;
}

interface BulkResultRow {
  input: string;
  mode: 'passive' | 'ai';
  status: 'pending' | 'running' | 'completed' | 'failed';
  scanId?: string;
  findingsCount?: number;
  error?: string;
}

const MAX_BULK_TARGETS = 20;

type NavTab = 'scanner' | 'wayback' | 'ai' | 'history';
type ResultTab = 'overview' | 'wayback' | 'findings' | 'graph' | 'trace';
type FindingFilter = 'all' | 'open' | 'accepted' | 'fixed' | 'high_plus' | 'unknown';

const SEVERITY_TEXT_CLASS: Record<string, string> = {
  critical: 'text-rose-400',
  high: 'text-orange-400',
  medium: 'text-amber-300',
  low: 'text-sky-300',
  info: 'text-slate-400',
};

const TYPE_DESCRIPTIONS: Record<ScanInputType, string> = {
  domain: 'Site preview, DNS, SPF/DMARC/DKIM/BIMI, DNSSEC, TLS, HTTP headers, security.txt & Wayback leaks',
  email: 'Gravatar avatar & public profile, mail-domain DNS/BIMI logo & role-address check',
  username: 'Public avatars, bios, links, 12 platforms & Wayback historical snapshots',
  phone: 'E.164 country/region, open-web directory mentions & WhatsApp/Telegram pivots',
};

export default function App() {
  const [nav, setNav] = useState<NavTab>('scanner');
  const [resultTab, setResultTab] = useState<ResultTab>('overview');
  const [query, setQuery] = useState('');
  const [forcedType, setForcedType] = useState<ScanInputType | 'auto'>('auto');
  const [scanning, setScanning] = useState(false);
  const [scanningMode, setScanningMode] = useState<'passive' | 'ai'>('passive');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [active, setActive] = useState<ScanPayload | null>(null);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [aiConfig, setAiConfig] = useState<AiConfigView | null>(null);
  const [aiTools, setAiTools] = useState<OsintToolInfo[]>([]);
  const [filter, setFilter] = useState<FindingFilter>('all');
  const [searchText, setSearchText] = useState('');
  const [drafts, setDrafts] = useState<
    Record<string, { status: 'open' | 'accepted' | 'fixed'; riskNote: string }>
  >({});
  const [savingId, setSavingId] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [bulkMode, setBulkMode] = useState(false);
  const [bulkText, setBulkText] = useState('');
  const [bulkResults, setBulkResults] = useState<BulkResultRow[]>([]);
  const [liveAi, setLiveAi] = useState<LiveAiState | null>(null);
  const [storageBackend, setStorageBackend] = useState<'sqlite' | 'postgres'>('sqlite');
  const abortRef = useRef<AbortController | null>(null);

  const detected = useMemo(
    () => tryDetectScanInput(query, forcedType === 'auto' ? undefined : forcedType),
    [query, forcedType],
  );

  const bulkLines = useMemo(
    () =>
      bulkText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0),
    [bulkText],
  );

  const syncDrafts = useCallback((payload: ScanPayload) => {
    const next: Record<string, { status: 'open' | 'accepted' | 'fixed'; riskNote: string }> = {};
    for (const f of payload.report.findings) {
      next[f.id] = {
        status: f.status === 'accepted' || f.status === 'fixed' ? f.status : 'open',
        riskNote: f.riskNote ?? '',
      };
    }
    setDrafts(next);
  }, []);

  const loadHistory = useCallback(async () => {
    try {
      const res = await scanApi.listScans(50);
      setHistory(res.scans);
    } catch {
      // Surfacing happens during active actions.
    }
  }, []);

  const loadAiMeta = useCallback(async () => {
    try {
      const [cfg, toolRes, health] = await Promise.all([
        scanApi.getAiConfig(),
        scanApi.listAiTools(),
        scanApi.getHealth().catch(() => null),
      ]);
      setAiConfig(cfg);
      setAiTools(toolRes.tools);
      if (health?.storage === 'postgres' || health?.storage === 'sqlite') {
        setStorageBackend(health.storage);
      }
    } catch {
      // Surfacing happens during active actions.
    }
  }, []);

  useEffect(() => {
    loadHistory();
    loadAiMeta();
  }, [loadHistory, loadAiMeta]);

  function stopActiveScan() {
    abortRef.current?.abort();
  }

  async function executeScan(inputValue: string, inputType?: ScanInputType, mode: 'passive' | 'ai' = 'passive') {
    if (mode === 'ai' && !aiConfig?.configured) {
      setError('Add your OpenAI-compatible API URL and model below to run an AI scan.');
      setNav('ai');
      return;
    }
    setError(null);
    setNotice(null);
    setScanningMode(mode);
    setScanning(true);
    setLiveAi(null);
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      let payload: ScanPayload;
      if (mode === 'ai') {
        setLiveAi({
          step: 0,
          maxSteps: 10,
          phase: 'thinking',
          activeTool: null,
          activeArgs: null,
          trace: [],
          findingsCount: 0,
        });
        payload = await scanApi.runAiScanStream(
          inputValue,
          inputType,
          {
            onStep: (d) =>
              setLiveAi((prev) =>
                prev ? { ...prev, step: d.step, maxSteps: d.maxSteps, phase: d.phase } : prev,
              ),
            onToolStart: (d) =>
              setLiveAi((prev) =>
                prev
                  ? { ...prev, phase: 'tool', activeTool: d.tool, activeArgs: d.args }
                  : prev,
              ),
            onToolResult: ({ entry }) =>
              setLiveAi((prev) =>
                prev
                  ? {
                      ...prev,
                      activeTool: null,
                      activeArgs: null,
                      trace: [...prev.trace, entry],
                    }
                  : prev,
              ),
            onFinding: () =>
              setLiveAi((prev) =>
                prev ? { ...prev, findingsCount: prev.findingsCount + 1 } : prev,
              ),
          },
          controller.signal,
        );
      } else {
        payload = await scanApi.runScan(inputValue, inputType);
      }
      setActive(payload);
      setQuery(payload.scan.inputValue);
      syncDrafts(payload);
      setFilter('all');
      setSearchText('');
      setNav('scanner');
      setResultTab('overview');
      await loadHistory();
    } catch (err) {
      if (controller.signal.aborted) {
        setNotice('Investigation stopped.');
      } else {
        setError(err instanceof Error ? err.message : 'Scan failed.');
      }
    } finally {
      abortRef.current = null;
      setScanning(false);
      setLiveAi(null);
    }
  }

  async function executeBulkScan(mode: 'passive' | 'ai') {
    if (mode === 'ai' && !aiConfig?.configured) {
      setError('Add your OpenAI-compatible API URL and model below to run AI bulk scans.');
      setNav('ai');
      return;
    }
    const targets = bulkLines.slice(0, MAX_BULK_TARGETS);
    if (targets.length === 0) {
      setError('Enter at least one domain, email, or username (one per line).');
      return;
    }
    setError(null);
    setNotice(
      bulkLines.length > MAX_BULK_TARGETS
        ? `Running the first ${MAX_BULK_TARGETS} targets (limit per batch).`
        : null,
    );
    setScanningMode(mode);
    setScanning(true);
    setBulkResults(targets.map((input) => ({ input, mode, status: 'pending' })));

    let lastPayload: ScanPayload | null = null;
    for (let i = 0; i < targets.length; i += 1) {
      const target = targets[i];
      setBulkResults((prev) =>
        prev.map((row, idx) => (idx === i ? { ...row, status: 'running' } : row)),
      );
      try {
        const payload =
          mode === 'ai'
            ? await scanApi.runAiScan(target)
            : await scanApi.runScan(target);
        lastPayload = payload;
        setBulkResults((prev) =>
          prev.map((row, idx) =>
            idx === i
              ? {
                  ...row,
                  status: 'completed',
                  scanId: payload.scan.id,
                  findingsCount: payload.report.findingsCount,
                }
              : row,
          ),
        );
      } catch (err) {
        setBulkResults((prev) =>
          prev.map((row, idx) =>
            idx === i
              ? {
                  ...row,
                  status: 'failed',
                  error: err instanceof Error ? err.message : 'Failed',
                }
              : row,
          ),
        );
      }
    }

    if (lastPayload) {
      setActive(lastPayload);
      syncDrafts(lastPayload);
      setResultTab('overview');
    }
    await loadHistory();
    setScanning(false);
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (bulkMode) {
      executeBulkScan('passive');
      return;
    }
    executeScan(query, forcedType === 'auto' ? undefined : forcedType, 'passive');
  }

  async function handleOpenScan(scanId: string) {
    setError(null);
    setNotice(null);
    try {
      const payload = await scanApi.getScan(scanId);
      setActive(payload);
      syncDrafts(payload);
      setQuery(payload.scan.inputValue);
      setForcedType(payload.scan.inputType);
      setFilter('all');
      setSearchText('');
      setNav('scanner');
      setResultTab('overview');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open scan.');
    }
  }

  async function handleDeleteScan(scanId: string) {
    setError(null);
    try {
      await scanApi.deleteScan(scanId);
      if (active?.scan.id === scanId) {
        setActive(null);
      }
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete scan.');
    }
  }

  async function handleSaveTriage(finding: RankedScanFinding) {
    if (!active) return;
    const draft = drafts[finding.id];
    if (!draft) return;
    setSavingId(finding.id);
    setError(null);
    setNotice(null);
    try {
      await scanApi.triageFinding(
        finding.id,
        draft.status,
        draft.riskNote.trim() ? draft.riskNote.trim() : null,
      );
      const refreshed = await scanApi.getScan(active.scan.id);
      setActive(refreshed);
      syncDrafts(refreshed);
      setNotice(`Saved triage for ${finding.type}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save triage update.');
    } finally {
      setSavingId(null);
    }
  }

  async function handleExportMarkdown() {
    if (!active) return;
    setExporting(true);
    setError(null);
    try {
      const md = await scanApi.getMarkdownReport(active.scan.id);
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `exposure-${active.scan.inputValue.replaceAll(/[^a-z0-9._-]/gi, '_')}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setExporting(false);
    }
  }

  async function handleExportJson() {
    if (!active) return;
    setExporting(true);
    setError(null);
    try {
      const jsonText = await scanApi.getJsonReport(active.scan.id);
      const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `exposure-${active.scan.inputValue.replaceAll(/[^a-z0-9._-]/gi, '_')}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JSON export failed.');
    } finally {
      setExporting(false);
    }
  }

  const getPivotTarget = useCallback(
    (node: ScanGraphNode): string | null => {
      if (!active || node.kind === 'target') return null;
      if (node.id.startsWith('entity:')) {
        const direct = tryDetectScanInput(node.url ?? node.sublabel);
        if (direct && direct.value !== active.scan.inputValue) return direct.value;
      }
      const match = active.report.findings.find((f) => `finding:${f.id}` === node.id);
      if (!match) return null;
      const candidates = [match.url, match.value];
      for (const raw of candidates) {
        if (!raw) continue;
        const firstToken = raw.trim().split(/\s+/)[0];
        const parsed = tryDetectScanInput(firstToken);
        if (parsed && parsed.value !== active.scan.inputValue) {
          return parsed.value;
        }
      }
      return null;
    },
    [active],
  );

  const filteredFindings = useMemo(() => {
    const all = active?.report.findings ?? [];
    const q = searchText.trim().toLowerCase();
    return all.filter((f) => {
      if (filter === 'high_plus' && f.severity !== 'critical' && f.severity !== 'high') return false;
      if (filter === 'open' && f.status !== 'open') return false;
      if (filter === 'accepted' && f.status !== 'accepted') return false;
      if (filter === 'fixed' && f.status !== 'fixed') return false;
      if (filter === 'unknown' && f.status !== 'unknown') return false;
      if (q) {
        const hay = `${f.type} ${f.value} ${f.source} ${f.platform ?? ''} ${f.riskNote ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [active, filter, searchText]);

  return (
    <div className="min-h-screen bg-[#0b0f17] text-slate-100">
      <header className="border-b border-slate-800/90 bg-[#0b0f17]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 min-h-16 py-2.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
          <button
            type="button"
            onClick={() => setNav('scanner')}
            className="text-base font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Exposure Audit
          </button>

          <nav aria-label="Primary" className="flex items-center gap-4 sm:gap-6 text-sm font-medium">
            <button
              type="button"
              onClick={() => setNav('scanner')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'scanner'
                  ? 'border-emerald-500 text-slate-100'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Scanner
            </button>
            <button
              type="button"
              onClick={() => setNav('wayback')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'wayback'
                  ? 'border-emerald-500 text-slate-100'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Wayback
            </button>
            <button
              type="button"
              onClick={() => {
                setNav('ai');
                loadAiMeta();
              }}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'ai'
                  ? 'border-emerald-500 text-slate-100'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              AI
            </button>
            <button
              type="button"
              onClick={() => {
                setNav('history');
                loadHistory();
              }}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'history'
                  ? 'border-emerald-500 text-slate-100'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              History
            </button>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              disabled={!active || exporting}
              onClick={handleExportMarkdown}
              className="px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              <Download className="h-3.5 w-3.5" />
              {exporting ? 'Exporting…' : 'Export report'}
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-10 space-y-8">
        {nav === 'scanner' && (
          <>
            <section className="space-y-4">
              <div className="space-y-1.5">
                <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
                  Public OSINT lookup
                </h1>
                <p className="text-sm text-slate-400 max-w-3xl">
                  Enter a domain, email, username, or phone number to gather public profiles, images, and connected OSINT, then click any card to dig deeper.
                </p>
              </div>

              <form onSubmit={handleSubmit} className="pt-2 space-y-2.5">
                {!bulkMode ? (
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <div className="relative flex-1">
                      <Search className="h-4 w-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        aria-label="Domain, email, username, or phone"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        placeholder="example.com, you@example.com, handle, or +14155552671"
                        autoFocus
                        className="w-full h-11 pl-10 pr-4 bg-slate-900 border border-slate-700 focus:border-emerald-500 focus:outline-none text-sm font-mono text-slate-100 placeholder:text-slate-500"
                      />
                    </div>

                    <select
                      aria-label="Input type override"
                      value={forcedType}
                      onChange={(e) => setForcedType(e.target.value as ScanInputType | 'auto')}
                      className="h-11 px-3 bg-slate-900 border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-medium text-slate-200 shrink-0"
                    >
                      <option value="auto">Auto-detect</option>
                      <option value="domain">Domain</option>
                      <option value="email">Email</option>
                      <option value="username">Username</option>
                      <option value="phone">Phone</option>
                    </select>

                    <button
                      type="button"
                      onClick={() => setBulkMode(true)}
                      className="h-11 px-3 bg-slate-900 border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-300 inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <List className="h-3.5 w-3.5" />
                      Bulk
                    </button>

                    <button
                      type="submit"
                      disabled={scanning || !query.trim()}
                      className="h-11 px-5 bg-slate-800 hover:bg-slate-700 border border-slate-700 disabled:bg-slate-900 disabled:text-slate-600 text-slate-100 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
                    >
                      {scanning && scanningMode === 'passive' ? 'Scanning…' : 'Scan'}
                    </button>

                    <button
                      type="button"
                      disabled={scanning || !query.trim()}
                      onClick={() =>
                        executeScan(query, forcedType === 'auto' ? undefined : forcedType, 'ai')
                      }
                      className="h-11 px-5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-sm font-medium transition-colors inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {scanning && scanningMode === 'ai' ? 'Investigating…' : 'AI Scan'}
                    </button>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    <textarea
                      aria-label="Bulk scan targets"
                      rows={4}
                      value={bulkText}
                      onChange={(e) => setBulkText(e.target.value)}
                      placeholder={'example.com\noctocat\ninfo@example.com'}
                      className="w-full p-3.5 bg-slate-900 border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-mono text-slate-100 placeholder:text-slate-500"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2.5">
                      <button
                        type="button"
                        onClick={() => setBulkMode(false)}
                        className="text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                      >
                        Back to single input
                      </button>
                      <div className="flex items-center gap-2.5">
                        <span className="text-xs font-mono text-slate-500 tabular-nums">
                          {Math.min(bulkLines.length, MAX_BULK_TARGETS)} / {MAX_BULK_TARGETS} targets
                        </span>
                        <button
                          type="submit"
                          disabled={scanning || bulkLines.length === 0}
                          className="h-9 px-4 bg-slate-800 hover:bg-slate-700 border border-slate-700 disabled:text-slate-600 text-slate-100 text-xs font-medium cursor-pointer disabled:cursor-not-allowed"
                        >
                          Bulk Scan
                        </button>
                        <button
                          type="button"
                          disabled={scanning || bulkLines.length === 0}
                          onClick={() => executeBulkScan('ai')}
                          className="h-9 px-4 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed"
                        >
                          <Sparkles className="h-3.5 w-3.5" />
                          Bulk AI Scan
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-start justify-between gap-3 text-xs text-slate-400">
                  <div className="space-y-0.5">
                    <div>
                      {bulkMode ? (
                        <span>Enter one domain, email, or username per line (max {MAX_BULK_TARGETS} per batch).</span>
                      ) : detected ? (
                        <span>
                          Detected <span className="font-mono text-slate-200">{detected.type}</span>
                          <span aria-hidden="true"> · </span>
                          {TYPE_DESCRIPTIONS[detected.type]}
                        </span>
                      ) : (
                        <span>Auto-detects domains, emails, usernames, and phone numbers. No login required.</span>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      {aiConfig?.configured ? (
                        <span>
                          AI ready: <span className="text-emerald-400">{aiConfig.model}</span> · {aiConfig.toolCount} OSINT tools
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setNav('ai')}
                          className="text-left text-slate-400 hover:text-emerald-400 transition-colors cursor-pointer"
                        >
                          Configure OpenAI-compatible API in AI tab to enable autonomous AI Scan ({aiTools.length || 24} tools ready)
                        </button>
                      )}
                    </div>
                  </div>

                  {!bulkMode && (
                    <div className="flex items-center gap-3 shrink-0">
                      <span className="text-slate-500">Try:</span>
                      {['example.com', 'octocat', 'info@example.com'].map((sample) => (
                        <button
                          key={sample}
                          type="button"
                          onClick={() => {
                            setQuery(sample);
                            setForcedType('auto');
                          }}
                          className="font-mono text-slate-300 hover:text-emerald-400 transition-colors cursor-pointer"
                        >
                          {sample}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </form>
            </section>

            {error && (
              <div
                role="alert"
                className="border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200"
              >
                {error}
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200"
              >
                {notice}
              </div>
            )}

            {bulkResults.length > 0 && (
              <section className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
                <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-200">
                    Bulk batch ({bulkResults.filter((r) => r.status === 'completed').length}/{bulkResults.length} completed)
                  </span>
                  {!scanning && (
                    <button
                      type="button"
                      onClick={() => setBulkResults([])}
                      className="text-slate-500 hover:text-slate-300 cursor-pointer"
                    >
                      Dismiss
                    </button>
                  )}
                </div>
                <table className="w-full text-left text-xs">
                  <tbody className="divide-y divide-slate-800/80">
                    {bulkResults.map((row) => (
                      <tr key={row.input}>
                        <td className="px-4 py-2.5 font-mono text-slate-100">{row.input}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-400">{row.mode}</td>
                        <td
                          className={`px-4 py-2.5 font-mono ${
                            row.status === 'completed'
                              ? 'text-emerald-400'
                              : row.status === 'failed'
                                ? 'text-rose-400'
                                : row.status === 'running'
                                  ? 'text-amber-300'
                                  : 'text-slate-500'
                          }`}
                        >
                          {row.status}
                          {row.error ? ` (${row.error})` : ''}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-300">
                          {row.findingsCount !== undefined ? `${row.findingsCount} findings` : '—'}
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          {row.scanId && (
                            <button
                              type="button"
                              onClick={() => handleOpenScan(row.scanId!)}
                              className="text-emerald-400 hover:text-emerald-300 font-medium cursor-pointer"
                            >
                              Open
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}

            {scanning && liveAi && (
              <section className="border border-slate-800 bg-slate-900/50 p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5">
                    <div className="text-sm font-medium text-slate-100">
                      AI investigating <span className="font-mono text-emerald-300">{query.trim()}</span>
                    </div>
                    <div className="text-xs font-mono text-slate-400 tabular-nums">
                      Step {liveAi.step || 1} / {liveAi.maxSteps} ·{' '}
                      {liveAi.phase === 'tool' && liveAi.activeTool
                        ? `Running ${liveAi.activeTool}…`
                        : 'Thinking…'}{' '}
                      · {liveAi.trace.length} tool call{liveAi.trace.length === 1 ? '' : 's'} ·{' '}
                      {liveAi.findingsCount} finding{liveAi.findingsCount === 1 ? '' : 's'} recorded
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={stopActiveScan}
                    className="px-3 py-1.5 text-xs font-medium border border-rose-500/40 hover:border-rose-400 text-rose-300 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Square className="h-3 w-3" />
                    Stop
                  </button>
                </div>

                {liveAi.trace.length > 0 && (
                  <div className="border-t border-slate-800 pt-3 space-y-1.5 max-h-56 overflow-y-auto font-mono text-[11px]">
                    {liveAi.trace.map((entry, idx) => (
                      <div key={`${entry.step}-${entry.tool}-${idx}`} className="flex items-baseline gap-3">
                        <span className="text-slate-500 tabular-nums w-12 shrink-0">step {entry.step}</span>
                        <span className="text-emerald-300 shrink-0">{entry.tool}</span>
                        <span className="text-slate-400 truncate flex-1">{entry.summary}</span>
                        <span className={entry.ok ? 'text-emerald-400' : 'text-amber-300'}>
                          {entry.ok ? 'ok' : 'warn'}
                        </span>
                        <span className="text-slate-500 tabular-nums shrink-0">{entry.durationMs}ms</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {scanning && !liveAi && bulkResults.length === 0 && (
              <div className="border border-slate-800 bg-slate-900/50 p-6 text-sm text-slate-300">
                Running passive checks and saving results to {storageBackend === 'postgres' ? 'PostgreSQL' : 'SQLite'}…
              </div>
            )}

            {!scanning && active && (
              <section className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-4 border-y border-slate-800 py-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-baseline gap-2.5">
                      <h2 className="text-lg font-semibold font-mono text-slate-100">
                        {active.scan.inputValue}
                      </h2>
                      <span className="text-xs font-mono text-slate-400">
                        {active.scan.inputType}
                        <span aria-hidden="true"> · </span>
                        {active.scan.mode === 'ai' ? (
                          <span className="text-emerald-400">ai ({active.ai?.model ?? 'agent'})</span>
                        ) : (
                          <span>passive</span>
                        )}
                        <span aria-hidden="true"> · </span>
                        {new Date(active.scan.startedAt).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 font-mono tabular-nums">
                      {active.report.findingsCount} findings
                      <span aria-hidden="true"> · </span>
                      <span className="text-rose-400">{active.report.counts.critical} critical</span>
                      <span aria-hidden="true"> · </span>
                      <span className="text-orange-400">{active.report.counts.high} high</span>
                      <span aria-hidden="true"> · </span>
                      <span className="text-amber-300">{active.report.counts.medium} medium</span>
                      <span aria-hidden="true"> · </span>
                      <span className="text-sky-300">{active.report.counts.low} low</span>
                      <span aria-hidden="true"> · </span>
                      <span>{active.report.counts.info} info</span>
                      {active.scan.summary && active.scan.summary.persistedCount + active.scan.summary.resolvedCount > 0 && (
                        <>
                          <span aria-hidden="true"> · </span>
                          <span className="text-emerald-300">
                            {active.scan.summary.newCount} new, {active.scan.summary.resolvedCount} resolved
                          </span>
                        </>
                      )}
                    </p>
                  </div>

                  <div className="flex items-center gap-3">
                    <div className="flex items-center p-0.5 bg-slate-900 border border-slate-800">
                      {(
                        [
                          ['overview', 'Overview'],
                          ...(active.scan.inputType === 'domain' || active.scan.inputType === 'username'
                            ? ([
                                [
                                  'wayback',
                                  `Wayback (${
                                    active.report.findings.filter(
                                      (f) => f.type === 'wayback_leaked_file' || f.type === 'wayback_archived_page',
                                    ).length
                                  })`,
                                ],
                              ] as const)
                            : []),
                          ['findings', `All findings (${active.report.findingsCount})`],
                          ['graph', 'Graph'],
                          ...(active.ai ? ([['trace', `Tool trace (${active.ai.toolTrace.length})`]] as const) : []),
                        ] as ReadonlyArray<readonly [ResultTab, string]>
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          onClick={() => setResultTab(id)}
                          className={`px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
                            resultTab === id
                              ? 'bg-slate-800 text-slate-100'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>

                    <button
                      type="button"
                      disabled={exporting}
                      onClick={handleExportJson}
                      className="px-3 py-1.5 text-xs font-medium border border-slate-700 hover:border-emerald-500 text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:text-slate-500"
                    >
                      <Download className="h-3.5 w-3.5" />
                      JSON
                    </button>

                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() =>
                        executeScan(active.scan.inputValue, active.scan.inputType, active.scan.mode)
                      }
                      className="px-3 py-1.5 text-xs font-medium border border-slate-700 hover:border-slate-500 text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Rescan
                    </button>
                  </div>
                </div>

                {active.ai && (
                  <div className="border border-slate-800 bg-slate-900/50 p-5 space-y-1.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                      <span className="font-medium text-emerald-300">AI investigation summary</span>
                      <span className="font-mono text-slate-500">
                        {active.ai.model} · {active.ai.steps} step{active.ai.steps === 1 ? '' : 's'} · {active.ai.toolTrace.length} tool call{active.ai.toolTrace.length === 1 ? '' : 's'}
                      </span>
                    </div>
                    <p className="text-sm text-slate-200 leading-relaxed whitespace-pre-wrap">
                      {active.ai.summary}
                    </p>
                  </div>
                )}

                {resultTab === 'graph' && (
                  <ScanGraphView
                    graph={active.graph}
                    getPivotTarget={getPivotTarget}
                    onPivot={(target, mode) => executeScan(target, undefined, mode)}
                  />
                )}

                {resultTab === 'trace' && active.ai && (
                  <AiToolTraceView ai={active.ai} onExportJson={handleExportJson} />
                )}

                {resultTab === 'overview' && (
                  <OsintMediaCards
                    findings={active.report.findings}
                    scanInputValue={active.scan.inputValue}
                    scanInputType={active.scan.inputType}
                    aiConfigured={Boolean(aiConfig?.configured)}
                    onPivot={(target, type, mode) => executeScan(target, type, mode)}
                  />
                )}

                {resultTab === 'wayback' &&
                  (active.scan.inputType === 'domain' || active.scan.inputType === 'username') && (
                    <WaybackPanel
                      mode="embedded"
                      initialTarget={active.scan.inputValue}
                      initialType={active.scan.inputType}
                      scanFindings={active.report.findings}
                      onPivot={(target, type, mode) => executeScan(target, type, mode)}
                    />
                  )}

                {resultTab === 'findings' && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-1 p-0.5 bg-slate-900 border border-slate-800">
                        {(
                          [
                            ['all', 'All'],
                            ['open', 'Open'],
                            ['high_plus', 'High+'],
                            ['accepted', 'Accepted'],
                            ['fixed', 'Fixed'],
                            ['unknown', 'Unknown'],
                          ] as const
                        ).map(([key, label]) => (
                          <button
                            key={key}
                            type="button"
                            onClick={() => setFilter(key)}
                            className={`px-2.5 py-1 text-xs font-medium whitespace-nowrap cursor-pointer ${
                              filter === key
                                ? 'bg-slate-800 text-slate-100'
                                : 'text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {label}
                          </button>
                        ))}
                      </div>

                      <input
                        type="text"
                        aria-label="Filter findings"
                        value={searchText}
                        onChange={(e) => setSearchText(e.target.value)}
                        placeholder="Filter results…"
                        className="h-8 px-3 bg-slate-900 border border-slate-800 focus:border-emerald-500 focus:outline-none text-xs text-slate-200 placeholder:text-slate-500 w-56"
                      />
                    </div>

                    <div className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
                      {filteredFindings.length === 0 ? (
                        <div className="p-8 text-center text-sm text-slate-400">
                          No findings match the current filter.
                        </div>
                      ) : (
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800 text-slate-400 font-medium">
                            <tr>
                              <th className="px-4 py-3">Signal</th>
                              <th className="px-4 py-3">Observed data</th>
                              <th className="px-4 py-3">Status</th>
                              <th className="px-4 py-3">Context</th>
                              <th className="px-4 py-3">Note</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/80 align-top">
                            {filteredFindings.map((f) => {
                              const draft = drafts[f.id] ?? {
                                status:
                                  f.status === 'accepted' || f.status === 'fixed' ? f.status : 'open',
                                riskNote: f.riskNote ?? '',
                              };
                              return (
                                <tr key={f.id} className="hover:bg-slate-800/30 transition-colors">
                                  <td
                                    className={`px-4 py-3 font-mono font-medium whitespace-nowrap ${SEVERITY_TEXT_CLASS[f.severity]}`}
                                  >
                                    {f.severity}
                                  </td>
                                  <td className="px-4 py-3 min-w-[270px] max-w-sm">
                                    <div className="font-mono text-slate-200">{f.type}</div>
                                    {f.url ? (
                                      <a
                                        href={f.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="font-mono text-emerald-400 hover:text-emerald-300 break-words inline-flex items-center gap-1 mt-1"
                                      >
                                        <span>{f.value}</span>
                                        <ExternalLink className="h-3 w-3 shrink-0" />
                                      </a>
                                    ) : (
                                      <div className="font-mono text-slate-400 break-words mt-1">
                                        {f.value}
                                      </div>
                                    )}
                                    {f.evidence && (
                                      <div className="text-[11px] text-slate-400 mt-1 break-words">
                                        {f.evidence}
                                      </div>
                                    )}
                                    <div className="text-[11px] text-slate-500 mt-1 font-mono">
                                      {f.platform ? `${f.platform} · ` : ''}
                                      {f.source}
                                    </div>
                                  </td>
                                  <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">
                                    {f.status}
                                  </td>
                                  <td className="px-4 py-3 text-slate-300 min-w-[200px] max-w-sm leading-relaxed">
                                    {f.fixStep}
                                  </td>
                                  <td className="px-4 py-3 min-w-[230px]">
                                    <div className="space-y-1.5">
                                      <div className="flex items-center gap-2">
                                        <select
                                          aria-label={`Status for ${f.type}`}
                                          value={draft.status}
                                          onChange={(e) =>
                                            setDrafts((prev) => ({
                                              ...prev,
                                              [f.id]: {
                                                ...draft,
                                                status: e.target.value as
                                                  | 'open'
                                                  | 'accepted'
                                                  | 'fixed',
                                              },
                                            }))
                                          }
                                          className="bg-[#0b0f17] border border-slate-700 px-2 py-1 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none"
                                        >
                                          <option value="open">open</option>
                                          <option value="accepted">accepted</option>
                                          <option value="fixed">fixed</option>
                                        </select>
                                        <button
                                          type="button"
                                          disabled={savingId === f.id}
                                          onClick={() => handleSaveTriage(f)}
                                          className="px-2.5 py-1 border border-slate-700 hover:border-emerald-500 text-[11px] font-medium text-slate-200 hover:text-emerald-300 cursor-pointer disabled:text-slate-500"
                                        >
                                          {savingId === f.id ? 'Saving…' : 'Save'}
                                        </button>
                                      </div>
                                      <input
                                        type="text"
                                        aria-label={`Note for ${f.type}`}
                                        maxLength={1000}
                                        value={draft.riskNote}
                                        onChange={(e) =>
                                          setDrafts((prev) => ({
                                            ...prev,
                                            [f.id]: { ...draft, riskNote: e.target.value },
                                          }))
                                        }
                                        placeholder="Optional note"
                                        className="w-full bg-[#0b0f17] border border-slate-800 focus:border-emerald-500 focus:outline-none px-2 py-1 text-[11px] text-slate-200 placeholder:text-slate-600"
                                      />
                                    </div>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      )}
                    </div>
                  </div>
                )}
              </section>
            )}

            {!scanning && !active && history.length > 0 && (
              <section className="space-y-3 pt-4 border-t border-slate-800/80">
                <div className="flex items-center justify-between text-xs">
                  <h2 className="font-medium text-slate-300">Recent scans</h2>
                  <button
                    type="button"
                    onClick={() => setNav('history')}
                    className="text-slate-400 hover:text-emerald-400 cursor-pointer"
                  >
                    View all
                  </button>
                </div>
                <ScanHistoryView
                  scans={history.slice(0, 5)}
                  activeScanId={null}
                  onOpen={handleOpenScan}
                  onDelete={handleDeleteScan}
                  onStartNew={() => setNav('scanner')}
                />
              </section>
            )}
          </>
        )}

        {nav === 'wayback' && (
          <WaybackPanel
            mode="standalone"
            onPivot={(target, type, mode) => executeScan(target, type, mode)}
          />
        )}

        {nav === 'ai' && (
          <AiSettingsView
            config={aiConfig}
            tools={aiTools}
            onConfigChange={(next) => {
              setAiConfig(next);
              setError(null);
            }}
          />
        )}

        {nav === 'history' && (
          <section className="space-y-5">
            <div className="space-y-1">
              <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Scan history</h1>
              <p className="text-sm text-slate-400">
                {storageBackend === 'postgres' ? (
                  <>Stored in PostgreSQL (<span className="font-mono text-xs text-slate-300">DATABASE_URL</span>).</>
                ) : (
                  <>
                    Stored locally in SQLite (<span className="font-mono text-xs text-slate-300">.data/exposure-audit.sqlite</span>).
                  </>
                )}
              </p>
            </div>
            <ScanHistoryView
              scans={history}
              activeScanId={active?.scan.id ?? null}
              onOpen={handleOpenScan}
              onDelete={handleDeleteScan}
              onStartNew={() => setNav('scanner')}
            />
          </section>
        )}
      </main>
    </div>
  );
}
