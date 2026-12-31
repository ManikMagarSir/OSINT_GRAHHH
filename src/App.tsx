import { type FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  AtSign,
  CheckCircle2,
  Download,
  ExternalLink,
  Globe,
  History,
  Info,
  List,
  Mail,
  Phone,
  Printer,
  RefreshCw,
  Search,
  Sparkles,
  Square,
} from 'lucide-react';
import {
  scanApi,
  type AiConfigView,
  type AiToolTraceEntry,
  type CaseDossierPayload,
  type CaseListItem,
  type OsintToolInfo,
  type RankedScanFinding,
  type ScanGraphNode,
  type ScanPayload,
  type ScanRecord,
} from './api';
import { AiSettingsView } from './components/AiSettingsView';
import { AiToolTraceView } from './components/AiToolTraceView';
import { CaseDossierView } from './components/CaseDossierView';
import { OsintMediaCards } from './components/OsintMediaCards';
import { ScanGraphView } from './components/ScanGraphView';
import { ScanHistoryView } from './components/ScanHistoryView';
import { WaybackPanel } from './components/WaybackPanel';
import { tryDetectScanInput, type ScanInputType } from './shared/detect';
import {
  describeFindingForHumans,
  FRIENDLY_TARGET_PLACEHOLDERS,
  friendlyStatusLabel,
  friendlyTargetTypeLabel,
  summarizeReportForHumans,
} from './utils/plainEnglish';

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
type ResultTab = 'overview' | 'dossier' | 'wayback' | 'findings' | 'graph' | 'trace';
type FindingFilter = 'main' | 'all' | 'high_plus' | 'open' | 'accepted' | 'fixed' | 'unknown';

const TARGET_TYPE_OPTIONS: Array<{ value: ScanInputType | 'auto'; label: string }> = [
  { value: 'auto', label: 'Anything' },
  { value: 'email', label: 'Email' },
  { value: 'username', label: 'Username' },
  { value: 'phone', label: 'Phone' },
  { value: 'domain', label: 'Website' },
  { value: 'ip', label: 'Server IP' },
];

const EVERYDAY_SCENARIOS: Array<{
  type: ScanInputType;
  shortTitle: string;
  title: string;
  description: string;
  example: string;
  icon: typeof Mail;
}> = [
  {
    type: 'email',
    shortTitle: 'Friend’s email',
    title: 'Check a friend’s (or your) email',
    description: 'See if an email leaked in old hacks, shows public profile photos, or popped up on sketchy paste pages.',
    example: 'me@example.com',
    icon: Mail,
  },
  {
    type: 'username',
    shortTitle: 'Username',
    title: 'See where a username shows up',
    description: 'Find public accounts using that handle across 12+ social & community sites—plus old deleted pages.',
    example: 'octocat',
    icon: AtSign,
  },
  {
    type: 'phone',
    shortTitle: 'Phone number',
    title: 'Look up an unknown phone number',
    description: 'Check which country or region a number belongs to and where it is listed publicly on the web.',
    example: '+14155552671',
    icon: Phone,
  },
  {
    type: 'domain',
    shortTitle: 'Website link',
    title: 'Peek behind any website link',
    description: 'Preview what a site looks like, spot linked sister domains, and see older saved snapshots.',
    example: 'example.com',
    icon: Globe,
  },
];

const TYPE_DESCRIPTIONS: Record<ScanInputType, string> = {
  domain: 'Checks website preview, linked domains, past data leaks, and Time Machine snapshots',
  ip: 'Checks internet company owner, city/region, and open connections',
  email: 'Checks public profile photos, past data leaks, and sketchy paste-site mentions',
  username: 'Checks 12+ social & community sites plus old saved pages',
  phone: 'Checks country/area code and public web mentions',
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
  const [activeDossier, setActiveDossier] = useState<CaseDossierPayload | null>(null);
  const [cases, setCases] = useState<CaseListItem[]>([]);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [aiConfig, setAiConfig] = useState<AiConfigView | null>(null);
  const [aiTools, setAiTools] = useState<OsintToolInfo[]>([]);
  const [filter, setFilter] = useState<FindingFilter>('main');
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
  const inputRef = useRef<HTMLInputElement | null>(null);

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

  const humanSummary = useMemo(
    () => (active ? summarizeReportForHumans(active.report.findings) : null),
    [active],
  );

  const mainCluesCount = useMemo(() => {
    if (!active) return 0;
    return active.report.findings.filter((f) => !describeFindingForHumans(f).isTechSetting).length;
  }, [active]);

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
      const [scansRes, casesRes] = await Promise.all([
        scanApi.listScans(50),
        scanApi.listCases(50).catch(() => ({ cases: [] as CaseListItem[] })),
      ]);
      setHistory(scansRes.scans);
      setCases(casesRes.cases);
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

  async function executeScan(
    inputValue: string,
    inputType?: ScanInputType,
    mode: 'passive' | 'ai' = 'passive',
    caseId?: string | null,
  ) {
    if (!inputValue.trim()) {
      setError('Drop in an email, @username, phone number, or website first so we know what to look up.');
      return;
    }
    if (mode === 'ai' && !aiConfig?.configured) {
      setError('Connect an AI provider in the AI Sidekick tab first if you want the AI to investigate automatically.');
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
          caseId,
        );
      } else {
        payload = await scanApi.runScan(inputValue, inputType, caseId);
      }
      setActive(payload);
      setActiveDossier(payload.caseDossier ?? null);
      setQuery(payload.scan.inputValue);
      syncDrafts(payload);
      const hasMain = payload.report.findings.some((f) => !describeFindingForHumans(f).isTechSetting);
      setFilter(hasMain ? 'main' : 'all');
      setSearchText('');
      setNav('scanner');
      setResultTab('overview');
      if (caseId && payload.caseDossier && payload.caseDossier.report.targetsCount > 1) {
        setNotice(
          `Added ${payload.scan.inputValue} to "${payload.caseDossier.caseRecord.title}" (${payload.caseDossier.report.targetsCount} connected clues).`,
        );
      }
      await loadHistory();
    } catch (err) {
      if (controller.signal.aborted) {
        setNotice('Lookup stopped.');
      } else {
        setError(err instanceof Error ? err.message : 'Lookup could not finish.');
      }
    } finally {
      abortRef.current = null;
      setScanning(false);
      setLiveAi(null);
    }
  }

  async function executeBulkScan(mode: 'passive' | 'ai') {
    if (mode === 'ai' && !aiConfig?.configured) {
      setError('Connect an AI provider in the AI Sidekick tab first to run AI batch lookups.');
      setNav('ai');
      return;
    }
    const targets = bulkLines.slice(0, MAX_BULK_TARGETS);
    if (targets.length === 0) {
      setError('Enter at least one email, username, phone number, or website (one per line).');
      return;
    }
    setError(null);
    setNotice(
      bulkLines.length > MAX_BULK_TARGETS
        ? `Checking the first ${MAX_BULK_TARGETS} items (batch limit).`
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
      setActiveDossier(lastPayload.caseDossier ?? null);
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

  async function handleOpenScan(scanId: string, preferredTab?: ResultTab) {
    setError(null);
    setNotice(null);
    try {
      const payload = await scanApi.getScan(scanId);
      setActive(payload);
      setActiveDossier(payload.caseDossier ?? null);
      syncDrafts(payload);
      setQuery(payload.scan.inputValue);
      setForcedType(payload.scan.inputType);
      const hasMain = payload.report.findings.some((f) => !describeFindingForHumans(f).isTechSetting);
      setFilter(hasMain ? 'main' : 'all');
      setSearchText('');
      setNav('scanner');
      setResultTab(preferredTab ?? 'overview');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open saved lookup.');
    }
  }

  async function handleOpenCase(caseId: string) {
    setError(null);
    setNotice(null);
    try {
      const dossier = await scanApi.getCase(caseId);
      setActiveDossier(dossier);
      const latestScan = dossier.scans[0];
      if (latestScan) {
        const scanPayload = await scanApi.getScan(latestScan.id);
        setActive(scanPayload);
        syncDrafts(scanPayload);
        setQuery(scanPayload.scan.inputValue);
        setForcedType(scanPayload.scan.inputType);
      }
      setNav('scanner');
      setResultTab('dossier');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open linked investigation.');
    }
  }

  async function handleDeleteCase(caseId: string) {
    setError(null);
    try {
      await scanApi.deleteCase(caseId);
      if (activeDossier?.caseRecord.id === caseId) {
        setActiveDossier(null);
      }
      if (active?.scan.caseId === caseId) {
        setActive(null);
      }
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete saved story.');
    }
  }

  async function handleDeleteScan(scanId: string) {
    setError(null);
    try {
      await scanApi.deleteScan(scanId);
      if (active?.scan.id === scanId) {
        setActive(null);
        setActiveDossier(null);
      }
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete lookup.');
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
      setActiveDossier(refreshed.caseDossier ?? null);
      syncDrafts(refreshed);
      setNotice(`Saved note for "${describeFindingForHumans(finding).title}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save update.');
    } finally {
      setSavingId(null);
    }
  }

  function downloadBlob(text: string, mime: string, filename: string) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function handleExportMarkdown() {
    if (!active) return;
    setExporting(true);
    setError(null);
    try {
      const useDossier = Boolean(activeDossier && activeDossier.scans.length > 1);
      const md =
        useDossier && activeDossier
          ? await scanApi.getCaseMarkdownReport(activeDossier.caseRecord.id)
          : await scanApi.getMarkdownReport(active.scan.id);
      const base = (useDossier && activeDossier ? activeDossier.caseRecord.rootTarget : active.scan.inputValue).replaceAll(
        /[^a-z0-9._-]/gi,
        '_',
      );
      downloadBlob(md, 'text/markdown;charset=utf-8', `${useDossier ? 'dossier' : 'exposure'}-${base}.md`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not download summary.');
    } finally {
      setExporting(false);
    }
  }

  async function handleExportJson() {
    if (!active) return;
    setExporting(true);
    setError(null);
    try {
      const useDossier = Boolean(activeDossier && activeDossier.scans.length > 1);
      const jsonText =
        useDossier && activeDossier
          ? await scanApi.getCaseJsonReport(activeDossier.caseRecord.id)
          : await scanApi.getJsonReport(active.scan.id);
      const base = (useDossier && activeDossier ? activeDossier.caseRecord.rootTarget : active.scan.inputValue).replaceAll(
        /[^a-z0-9._-]/gi,
        '_',
      );
      downloadBlob(jsonText, 'application/json;charset=utf-8', `${useDossier ? 'dossier' : 'exposure'}-${base}.json`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not download full file.');
    } finally {
      setExporting(false);
    }
  }

  async function handleExportHtml() {
    if (!active) return;
    setExporting(true);
    setError(null);
    try {
      const useDossier = Boolean(activeDossier && activeDossier.scans.length > 1);
      const htmlText =
        useDossier && activeDossier
          ? await scanApi.getCaseHtmlReport(activeDossier.caseRecord.id)
          : await scanApi.getHtmlReport(active.scan.id);
      const base = (useDossier && activeDossier ? activeDossier.caseRecord.rootTarget : active.scan.inputValue).replaceAll(
        /[^a-z0-9._-]/gi,
        '_',
      );
      downloadBlob(htmlText, 'text/html;charset=utf-8', `${useDossier ? 'dossier' : 'exposure'}-${base}.html`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not download web page report.');
    } finally {
      setExporting(false);
    }
  }

  function handlePrintPdf() {
    if (!active) return;
    window.print();
  }

  const getPivotTarget = useCallback(
    (node: ScanGraphNode): string | null => {
      if (!active || node.kind === 'target') return null;
      if (node.id.startsWith('entity:')) {
        const direct = tryDetectScanInput(node.url ?? node.sublabel);
        if (direct && direct.value !== active.scan.inputValue) return direct.value;
      }
      const sourceFindings = activeDossier?.report.findings ?? active.report.findings;
      const match = sourceFindings.find(
        (f) => `finding:${f.id}` === node.id || `finding:${f.type.toLowerCase()}::${f.value.trim().toLowerCase()}` === node.id,
      );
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
    [active, activeDossier],
  );

  const filteredFindings = useMemo(() => {
    const all = active?.report.findings ?? [];
    const q = searchText.trim().toLowerCase();
    return all
      .filter((f) => {
        const human = describeFindingForHumans(f);
        if (filter === 'main' && human.isTechSetting) return false;
        if (filter === 'high_plus' && f.severity !== 'critical' && f.severity !== 'high') return false;
        if (filter === 'open' && f.status !== 'open') return false;
        if (filter === 'accepted' && f.status !== 'accepted') return false;
        if (filter === 'fixed' && f.status !== 'fixed') return false;
        if (filter === 'unknown' && f.status !== 'unknown') return false;
        if (q) {
          const hay = `${human.title} ${human.category} ${human.plainSummary} ${f.type} ${f.value} ${f.source} ${f.platform ?? ''} ${f.riskNote ?? ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        const aTech = describeFindingForHumans(a).isTechSetting ? 1 : 0;
        const bTech = describeFindingForHumans(b).isTechSetting ? 1 : 0;
        if (aTech !== bTech) return aTech - bTech;
        return a.rank - b.rank;
      });
  }, [active, filter, searchText]);

  return (
    <div className="min-h-screen bg-[var(--color-background)] text-[var(--color-foreground)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-xl focus:px-4 focus:py-2 focus:bg-indigo-700 focus:text-white focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>

      <header className="no-print border-b border-[var(--color-border)] bg-white">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-14 sm:h-16 flex items-center justify-between gap-4 sm:gap-8">
          <button
            type="button"
            onClick={() => {
              setNav('scanner');
              setActive(null);
              setActiveDossier(null);
            }}
            className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer py-1"
          >
            Exposure Audit
          </button>

          <nav
            aria-label="Primary"
            className="hidden sm:flex items-center justify-center gap-7 text-sm font-medium"
          >
            <button
              type="button"
              aria-current={nav === 'scanner' ? 'page' : undefined}
              onClick={() => setNav('scanner')}
              className={`min-h-[38px] px-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'scanner'
                  ? 'border-indigo-700 text-indigo-800 font-semibold'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              Lookup
            </button>
            <button
              type="button"
              aria-current={nav === 'wayback' ? 'page' : undefined}
              onClick={() => setNav('wayback')}
              className={`min-h-[38px] px-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'wayback'
                  ? 'border-indigo-700 text-indigo-800 font-semibold'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              Time Machine
            </button>
            <button
              type="button"
              aria-current={nav === 'ai' ? 'page' : undefined}
              onClick={() => {
                setNav('ai');
                loadAiMeta();
              }}
              className={`min-h-[38px] px-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'ai'
                  ? 'border-indigo-700 text-indigo-800 font-semibold'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              AI Sidekick
            </button>
            <button
              type="button"
              aria-current={nav === 'history' ? 'page' : undefined}
              onClick={() => {
                setNav('history');
                loadHistory();
              }}
              className={`min-h-[38px] px-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                nav === 'history'
                  ? 'border-indigo-700 text-indigo-800 font-semibold'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              My History
            </button>
          </nav>

          <div className="shrink-0">
            {active ? (
              <button
                type="button"
                onClick={handlePrintPdf}
                className="min-h-[38px] px-4 py-1.5 rounded-xl text-xs font-semibold bg-indigo-700 hover:bg-indigo-800 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Printer className="h-3.5 w-3.5" aria-hidden="true" />
                Save PDF
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setNav('scanner');
                  requestAnimationFrame(() => inputRef.current?.focus());
                }}
                className="min-h-[38px] px-4 py-1.5 rounded-xl text-xs font-semibold bg-indigo-700 hover:bg-indigo-800 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Search className="h-3.5 w-3.5" aria-hidden="true" />
                Look Up
              </button>
            )}
          </div>
        </div>
      </header>

      <main
        id="main-content"
        tabIndex={-1}
        className="no-print max-w-6xl mx-auto px-4 sm:px-6 pt-5 pb-24 sm:py-10 space-y-6 sm:space-y-8 focus:outline-none"
      >
        {nav === 'scanner' && (
          <>
            <section
              className={`rounded-2xl sm:rounded-3xl border border-[var(--color-border)] bg-white ${
                active && !bulkMode ? 'p-3 sm:p-5 sm:space-y-3' : 'p-4 sm:p-10 space-y-4 sm:space-y-6'
              }`}
            >
              {(!active || bulkMode) && (
                <div className="space-y-2 max-w-3xl">
                  <h1 className="text-2xl sm:text-5xl font-bold tracking-tight text-slate-900 text-balance">
                    See what&apos;s out there about someone — in seconds.
                  </h1>
                  <p className="text-sm sm:text-base text-slate-600 leading-relaxed">
                    <span className="sm:hidden">
                      Check a friend&apos;s email for leaks, trace a username, or peek behind any website.
                    </span>
                    <span className="hidden sm:inline">
                      Check a friend&apos;s email for old data leaks, see if a username pops up on sketchy sites, look up a random phone number, or see what strangers can find about you.
                    </span>
                  </p>
                </div>
              )}

              <form onSubmit={handleSubmit} className={active && !bulkMode ? 'sm:space-y-2.5' : 'space-y-3 sm:space-y-4'} noValidate>
                {!bulkMode ? (
                  <>
                    <div className={active ? 'flex items-center gap-2' : 'flex flex-col sm:flex-row gap-2.5'}>
                      <div className="relative flex-1 min-w-0">
                        <Search
                          className="h-4 w-4 text-slate-400 absolute left-3.5 sm:left-4 top-1/2 -translate-y-1/2 pointer-events-none"
                          aria-hidden="true"
                        />
                        <input
                          ref={inputRef}
                          id="scan-target-input"
                          type="text"
                          aria-label="Enter an email, username, phone number, or website"
                          aria-invalid={Boolean(error)}
                          value={query}
                          onChange={(e) => {
                            setQuery(e.target.value);
                            if (error) setError(null);
                          }}
                          placeholder={FRIENDLY_TARGET_PLACEHOLDERS[forcedType]}
                          autoFocus={!active}
                          className="w-full h-11 sm:h-12 pl-10 sm:pl-11 pr-3.5 sm:pr-4 rounded-xl sm:rounded-2xl bg-[#f5f6fb] border border-[var(--color-border)] focus:bg-white focus:border-indigo-600 text-sm text-slate-900 placeholder:text-slate-500"
                        />
                      </div>

                      <div className={active ? 'flex items-center gap-2 shrink-0' : 'flex items-center gap-2 sm:contents'}>
                        <select
                          aria-label="What are you checking?"
                          value={forcedType}
                          onChange={(e) => setForcedType(e.target.value as ScanInputType | 'auto')}
                          className={`${
                            active ? 'hidden sm:block' : 'w-28 sm:w-auto'
                          } h-11 sm:h-12 px-3 sm:px-3.5 rounded-xl sm:rounded-2xl bg-[#f5f6fb] border border-[var(--color-border)] focus:bg-white focus:border-indigo-600 text-xs font-semibold text-slate-800 shrink-0 cursor-pointer`}
                        >
                          {TARGET_TYPE_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>

                        <button
                          type="submit"
                          disabled={scanning}
                          className={`${
                            active ? 'px-4 sm:px-6' : 'flex-1 sm:flex-none px-5 sm:px-6'
                          } h-11 sm:h-12 rounded-xl sm:rounded-2xl bg-indigo-700 hover:bg-indigo-800 disabled:bg-slate-200 disabled:text-slate-500 text-white text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed`}
                        >
                          {scanning && scanningMode === 'passive'
                            ? 'Checking…'
                            : active
                              ? 'Search'
                              : 'Look It Up'}
                        </button>
                      </div>

                      <button
                        type="button"
                        disabled={scanning}
                        onClick={() =>
                          executeScan(query, forcedType === 'auto' ? undefined : forcedType, 'ai')
                        }
                        className={`${
                          aiConfig?.configured ? 'inline-flex' : 'hidden sm:inline-flex'
                        } h-11 sm:h-12 px-5 rounded-xl sm:rounded-2xl bg-white hover:bg-indigo-50/70 border border-[var(--color-border)] hover:border-indigo-600 disabled:bg-slate-100 disabled:text-slate-400 text-slate-800 text-sm font-semibold transition-colors items-center justify-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed`}
                      >
                        <Sparkles className="h-4 w-4 text-indigo-700" aria-hidden="true" />
                        {scanning && scanningMode === 'ai' ? 'Digging…' : 'Ask AI Sidekick'}
                      </button>
                    </div>
                  </>
                ) : (
                  <div className="space-y-3">
                    <textarea
                      aria-label="Enter multiple emails, usernames, or websites, one per line"
                      rows={4}
                      value={bulkText}
                      onChange={(e) => setBulkText(e.target.value)}
                      placeholder={'friend@example.com\noctocat\nexample.com'}
                      className="w-full p-4 rounded-2xl bg-[#f5f6fb] border border-[var(--color-border)] focus:bg-white focus:border-indigo-600 text-sm font-mono text-slate-900 placeholder:text-slate-500"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <button
                        type="button"
                        onClick={() => setBulkMode(false)}
                        className="min-h-[36px] text-xs font-semibold text-indigo-700 hover:text-indigo-800 cursor-pointer"
                      >
                        ← Back to single search box
                      </button>
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="text-xs text-slate-600 tabular-nums">
                          {Math.min(bulkLines.length, MAX_BULK_TARGETS)} / {MAX_BULK_TARGETS} items
                        </span>
                        <button
                          type="submit"
                          disabled={scanning}
                          className="min-h-[40px] px-5 rounded-xl bg-indigo-700 hover:bg-indigo-800 disabled:bg-slate-200 disabled:text-slate-500 text-white text-xs font-semibold cursor-pointer disabled:cursor-not-allowed transition-colors"
                        >
                          Look Up All
                        </button>
                        <button
                          type="button"
                          disabled={scanning}
                          onClick={() => executeBulkScan('ai')}
                          className="min-h-[40px] px-4 rounded-xl border border-[var(--color-border)] bg-white hover:border-indigo-600 disabled:text-slate-400 text-slate-800 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed transition-colors"
                        >
                          <Sparkles className="h-3.5 w-3.5 text-indigo-700" aria-hidden="true" />
                          Ask AI on All
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div
                  className={`${
                    active && !bulkMode ? 'hidden sm:flex' : 'flex'
                  } flex-wrap items-center justify-between gap-2.5 sm:gap-3 pt-1 text-xs text-slate-600`}
                >
                  <div className="space-y-1">
                    <div>
                      {bulkMode ? (
                        <span>Put one email, username, phone, or website on each line (up to {MAX_BULK_TARGETS}).</span>
                      ) : detected ? (
                        <span>
                          Looks like a <strong className="text-slate-900">{friendlyTargetTypeLabel(detected.type)}</strong>
                          <span className="hidden sm:inline">
                            <span aria-hidden="true"> · </span>
                            {TYPE_DESCRIPTIONS[detected.type]}
                          </span>
                        </span>
                      ) : (
                        <span className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
                          <span className="hidden sm:inline">Auto-detects what you type · Public info only ·</span>
                          <span className="sm:hidden">Public info only ·</span>
                          <button
                            type="button"
                            onClick={() => setBulkMode(true)}
                            className="inline-flex items-center gap-1 font-semibold text-indigo-700 hover:text-indigo-800 cursor-pointer"
                          >
                            <List className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span className="underline underline-offset-2">Check several at once</span>
                          </button>
                        </span>
                      )}
                    </div>
                    <div className="hidden sm:block">
                      {aiConfig?.configured ? (
                        <span className="text-slate-600">
                          AI Sidekick connected (<span className="font-semibold text-indigo-800">{aiConfig.model}</span>)
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setNav('ai')}
                          className="text-left text-slate-600 hover:text-indigo-700 transition-colors cursor-pointer"
                        >
                          Want the AI Sidekick to investigate and explain clues automatically? Connect it in the AI Sidekick tab.
                        </button>
                      )}
                    </div>
                  </div>

                  {!bulkMode && (
                    <div className="hidden sm:flex flex-wrap items-center gap-2">
                      <span className="text-slate-500">Try an example:</span>
                      {['me@example.com', 'octocat', 'example.com', '+14155552671'].map((sample) => (
                        <button
                          key={sample}
                          type="button"
                          onClick={() => {
                            setQuery(sample);
                            setForcedType('auto');
                            if (error) setError(null);
                          }}
                          className="px-2.5 py-1 rounded-lg bg-[#f5f6fb] hover:bg-indigo-50 font-mono text-slate-800 hover:text-indigo-800 transition-colors cursor-pointer"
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
                className="rounded-2xl border border-rose-200 bg-rose-50 px-5 py-3.5 text-sm text-rose-900"
              >
                {error}
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="rounded-2xl border border-emerald-200 bg-emerald-50 px-5 py-3.5 text-sm text-emerald-900"
              >
                {notice}
              </div>
            )}

            {bulkResults.length > 0 && (
              <section className="rounded-2xl border border-[var(--color-border)] bg-white overflow-x-auto">
                <div className="px-5 py-3.5 border-b border-[var(--color-border)] flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-900">
                    Batch lookup ({bulkResults.filter((r) => r.status === 'completed').length} of {bulkResults.length} finished)
                  </span>
                  {!scanning && (
                    <button
                      type="button"
                      onClick={() => setBulkResults([])}
                      className="text-slate-600 hover:text-slate-900 font-medium cursor-pointer"
                    >
                      Hide list
                    </button>
                  )}
                </div>
                <table className="w-full text-left text-xs">
                  <tbody className="divide-y divide-slate-100">
                    {bulkResults.map((row) => (
                      <tr key={row.input}>
                        <td className="px-5 py-3 font-mono font-medium text-slate-900">{row.input}</td>
                        <td className="px-4 py-3 text-slate-600">
                          {row.mode === 'ai' ? 'AI Sidekick' : 'Quick check'}
                        </td>
                        <td
                          className={`px-4 py-3 font-medium ${
                            row.status === 'completed'
                              ? 'text-emerald-700'
                              : row.status === 'failed'
                                ? 'text-rose-700'
                                : row.status === 'running'
                                  ? 'text-amber-700'
                                  : 'text-slate-500'
                          }`}
                        >
                          {row.status === 'completed'
                            ? 'Done'
                            : row.status === 'failed'
                              ? `Issue (${row.error ?? 'failed'})`
                              : row.status === 'running'
                                ? 'Checking…'
                                : 'Waiting'}
                        </td>
                        <td className="px-4 py-3 text-right tabular-nums text-slate-700">
                          {row.findingsCount !== undefined ? `${row.findingsCount} clues found` : '—'}
                        </td>
                        <td className="px-5 py-3 text-right">
                          {row.scanId && (
                            <button
                              type="button"
                              onClick={() => handleOpenScan(row.scanId!)}
                              className="text-indigo-700 hover:text-indigo-800 font-semibold cursor-pointer"
                            >
                              Open story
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
              <section className="rounded-2xl border border-[var(--color-border)] bg-white p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="text-base font-semibold text-slate-900">
                      AI Sidekick is checking <span className="font-mono text-indigo-700">{query.trim()}</span>
                    </div>
                    <div className="text-xs text-slate-600 tabular-nums">
                      Step {liveAi.step || 1} of {liveAi.maxSteps} ·{' '}
                      {liveAi.phase === 'tool' && liveAi.activeTool
                        ? `Checking ${liveAi.activeTool.replaceAll('_', ' ')}…`
                        : 'Connecting clues…'}{' '}
                      · {liveAi.trace.length} check{liveAi.trace.length === 1 ? '' : 's'} done ·{' '}
                      {liveAi.findingsCount} clue{liveAi.findingsCount === 1 ? '' : 's'} spotted
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={stopActiveScan}
                    className="min-h-[38px] px-3.5 py-1.5 rounded-xl text-xs font-semibold border border-rose-200 bg-rose-50 hover:bg-rose-100 text-rose-800 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                  >
                    <Square className="h-3 w-3" aria-hidden="true" />
                    Stop
                  </button>
                </div>

                {liveAi.trace.length > 0 && (
                  <div className="border-t border-slate-200 pt-3 space-y-2 max-h-56 overflow-y-auto text-xs">
                    {liveAi.trace.map((entry, idx) => (
                      <div key={`${entry.step}-${entry.tool}-${idx}`} className="flex items-baseline gap-3">
                        <span className="text-slate-500 tabular-nums w-14 shrink-0">Step {entry.step}</span>
                        <span className="font-medium text-indigo-800 shrink-0">
                          {entry.tool.replaceAll('_', ' ')}
                        </span>
                        <span className="text-slate-600 truncate flex-1">{entry.summary}</span>
                        <span className={entry.ok ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                          {entry.ok ? 'Done' : 'Partial'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {scanning && !liveAi && bulkResults.length === 0 && (
              <div className="rounded-2xl border border-[var(--color-border)] bg-white p-8 text-center text-sm text-slate-700">
                Checking public profiles, data leaks, and web archives…
              </div>
            )}

            {!scanning && !active && (
              <section aria-label="Popular things you can look up" className="space-y-3">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h2 className="text-base sm:text-lg font-bold text-slate-900">What do you want to check?</h2>
                  <span className="hidden sm:inline text-xs text-slate-600">
                    Pick one to set up the search bar, or type anything above
                  </span>
                </div>
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
                  {EVERYDAY_SCENARIOS.map((item) => {
                    const Icon = item.icon;
                    const isPicked = forcedType === item.type;
                    return (
                      <button
                        key={item.type}
                        type="button"
                        onClick={() => {
                          setForcedType(item.type);
                          setBulkMode(false);
                          setError(null);
                          requestAnimationFrame(() => inputRef.current?.focus());
                        }}
                        className={`text-left rounded-2xl border p-3.5 sm:p-5 flex flex-col gap-2 sm:gap-2.5 transition-all cursor-pointer ${
                          isPicked
                            ? 'border-indigo-600 bg-indigo-50/40 ring-2 ring-indigo-600/15'
                            : 'border-[var(--color-border)] bg-white hover:border-indigo-400 hover:bg-slate-50/60'
                        }`}
                      >
                        <div className="w-8 h-8 sm:w-9 sm:h-9 rounded-xl bg-indigo-50 text-indigo-700 flex items-center justify-center shrink-0">
                          <Icon className="h-4 w-4" aria-hidden="true" />
                        </div>
                        <div className="text-sm font-bold text-slate-900">
                          <span className="sm:hidden">{item.shortTitle}</span>
                          <span className="hidden sm:inline">{item.title}</span>
                        </div>
                        <p className="hidden sm:block text-xs text-slate-600 leading-relaxed flex-1">
                          {item.description}
                        </p>
                        <div className="text-[11px] sm:text-xs font-mono text-indigo-700 sm:pt-1 mt-auto truncate">
                          e.g. {item.example}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}

            {!scanning && active && humanSummary && (
              <section className="space-y-4 sm:space-y-6">
                <div className="rounded-2xl sm:rounded-3xl border border-[var(--color-border)] bg-white p-4 sm:p-6 space-y-4 sm:space-y-5">
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 sm:gap-4">
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="text-xs font-semibold text-indigo-700">
                        {friendlyTargetTypeLabel(active.scan.inputType)} lookup
                        <span aria-hidden="true"> · </span>
                        {active.scan.mode === 'ai' ? `AI Sidekick (${active.ai?.model ?? 'assistant'})` : 'Quick check'}
                        <span className="hidden sm:inline">
                          <span aria-hidden="true"> · </span>
                          {new Date(active.scan.startedAt).toLocaleString()}
                        </span>
                      </div>
                      <h2 className="text-xl sm:text-2xl font-bold text-slate-900 wrap-anywhere">
                        <span className="font-mono">{active.scan.inputValue}</span>
                      </h2>
                      <p className="text-xs sm:text-sm text-slate-700">
                        <strong className="font-semibold text-slate-900">{humanSummary.headline}.</strong>{' '}
                        <span className="hidden sm:inline">{humanSummary.subtitle}</span>
                      </p>
                    </div>

                    <div className="grid grid-cols-3 sm:flex sm:flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={exporting}
                        onClick={handleExportMarkdown}
                        className="min-h-[38px] px-2.5 sm:px-3.5 py-1.5 rounded-xl text-xs font-medium border border-[var(--color-border)] bg-white hover:border-indigo-600 text-slate-700 hover:text-indigo-800 inline-flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer disabled:text-slate-400 transition-colors"
                      >
                        <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span className="sm:hidden">Summary</span>
                        <span className="hidden sm:inline">Save Summary</span>
                      </button>
                      <button
                        type="button"
                        disabled={exporting}
                        onClick={handleExportJson}
                        className="min-h-[38px] px-2.5 sm:px-3.5 py-1.5 rounded-xl text-xs font-medium border border-[var(--color-border)] bg-white hover:border-indigo-600 text-slate-700 hover:text-indigo-800 inline-flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer disabled:text-slate-400 transition-colors"
                      >
                        <Download className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span>Full File</span>
                      </button>
                      <button
                        type="button"
                        disabled={scanning}
                        onClick={() =>
                          executeScan(
                            active.scan.inputValue,
                            active.scan.inputType,
                            active.scan.mode,
                            activeDossier?.caseRecord.id ?? active.scan.caseId,
                          )
                        }
                        className="min-h-[38px] px-2.5 sm:px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-[#f5f6fb] hover:bg-slate-200/80 text-slate-800 inline-flex items-center justify-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
                      >
                        <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span className="sm:hidden">Refresh</span>
                        <span className="hidden sm:inline">Check Again</span>
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 sm:gap-3 pt-2 border-t border-slate-100">
                    <div className="rounded-2xl bg-rose-50/80 border border-rose-200/80 px-3.5 sm:px-4 py-2.5 sm:py-3">
                      <div className="text-xs font-semibold text-rose-800">Watch out</div>
                      <div className="text-xl sm:text-2xl font-bold text-rose-900 tabular-nums mt-0.5">
                        {humanSummary.needsAttention}
                      </div>
                    </div>
                    <div className="rounded-2xl bg-amber-50/80 border border-amber-200/80 px-3.5 sm:px-4 py-2.5 sm:py-3">
                      <div className="text-xs font-semibold text-amber-800">Worth a peek</div>
                      <div className="text-xl sm:text-2xl font-bold text-amber-900 tabular-nums mt-0.5">
                        {humanSummary.worthChecking}
                      </div>
                    </div>
                    <div className="rounded-2xl bg-emerald-50/80 border border-emerald-200/80 px-3.5 sm:px-4 py-2.5 sm:py-3">
                      <div className="text-xs font-semibold text-emerald-800">Sorted out</div>
                      <div className="text-xl sm:text-2xl font-bold text-emerald-900 tabular-nums mt-0.5">
                        {humanSummary.handled}
                      </div>
                    </div>
                    <div className="rounded-2xl bg-[#f5f6fb] border border-[var(--color-border)] px-3.5 sm:px-4 py-2.5 sm:py-3">
                      <div className="text-xs font-semibold text-slate-600">Total clues</div>
                      <div className="text-xl sm:text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                        {humanSummary.total}
                      </div>
                    </div>
                  </div>

                  <div className="pt-1 overflow-x-auto -mx-1 px-1">
                    <div
                      role="tablist"
                      aria-label="Result sections"
                      className="inline-flex flex-nowrap sm:flex-wrap items-center gap-1 p-1 rounded-2xl bg-[#f5f6fb] border border-[var(--color-border)]"
                    >
                      {(
                        [
                          ['overview', 'Highlights'],
                          ...(activeDossier
                            ? ([['dossier', `Connected Clues (${activeDossier.report.targetsCount})`]] as const)
                            : []),
                          ...(active.scan.inputType === 'domain' || active.scan.inputType === 'username'
                            ? ([
                                [
                                  'wayback',
                                  `Time Machine (${
                                    active.report.findings.filter(
                                      (f) => f.type === 'wayback_leaked_file' || f.type === 'wayback_archived_page',
                                    ).length
                                  })`,
                                ],
                              ] as const)
                            : []),
                          ['findings', `All Clues (${active.report.findingsCount})`],
                          [
                            'graph',
                            activeDossier && activeDossier.scans.length > 1
                              ? `Clue Map (${activeDossier.report.targetsCount})`
                              : 'Clue Map',
                          ],
                          ...(active.ai ? ([['trace', `AI Notes (${active.ai.toolTrace.length})`]] as const) : []),
                        ] as ReadonlyArray<readonly [ResultTab, string]>
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          role="tab"
                          aria-selected={resultTab === id}
                          onClick={() => setResultTab(id)}
                          className={`min-h-[36px] px-3 sm:px-3.5 py-1.5 rounded-xl text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                            resultTab === id
                              ? 'bg-white text-slate-900 font-semibold shadow-xs'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {active.ai && (
                  <div className="rounded-2xl border border-indigo-200 bg-indigo-50/50 p-6 space-y-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-indigo-900">
                        <Sparkles className="h-3.5 w-3.5 text-indigo-700" aria-hidden="true" />
                        What AI Sidekick found
                      </span>
                      <span className="text-slate-600 tabular-nums">
                        {active.ai.model} · {active.ai.steps} step{active.ai.steps === 1 ? '' : 's'}
                      </span>
                    </div>
                    <p className="text-sm text-slate-800 leading-relaxed whitespace-pre-wrap wrap-anywhere">
                      {active.ai.summary}
                    </p>
                  </div>
                )}

                {resultTab === 'dossier' && activeDossier && (
                  <CaseDossierView
                    dossier={activeDossier}
                    activeScanId={active.scan.id}
                    exporting={exporting}
                    onSelectScan={(scanId) => handleOpenScan(scanId, 'overview')}
                    onPivot={(target, type, mode) =>
                      executeScan(target, type, mode, activeDossier.caseRecord.id)
                    }
                    getPivotTarget={getPivotTarget}
                    onExportMarkdown={handleExportMarkdown}
                    onExportJson={handleExportJson}
                    onExportHtml={handleExportHtml}
                    onPrintPdf={handlePrintPdf}
                  />
                )}

                {resultTab === 'graph' && (
                  <ScanGraphView
                    graph={
                      activeDossier && activeDossier.scans.length > 1
                        ? activeDossier.graph
                        : active.graph
                    }
                    getPivotTarget={getPivotTarget}
                    onPivot={(target, mode) =>
                      executeScan(
                        target,
                        undefined,
                        mode,
                        activeDossier?.caseRecord.id ?? active.scan.caseId,
                      )
                    }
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
                    onPivot={(target, type, mode) =>
                      executeScan(
                        target,
                        type,
                        mode,
                        activeDossier?.caseRecord.id ?? active.scan.caseId,
                      )
                    }
                  />
                )}

                {resultTab === 'wayback' &&
                  (active.scan.inputType === 'domain' || active.scan.inputType === 'username') && (
                    <WaybackPanel
                      mode="embedded"
                      initialTarget={active.scan.inputValue}
                      initialType={active.scan.inputType}
                      scanFindings={active.report.findings}
                      onPivot={(target, type, mode) =>
                        executeScan(
                          target,
                          type,
                          mode,
                          activeDossier?.caseRecord.id ?? active.scan.caseId,
                        )
                      }
                    />
                  )}

                {resultTab === 'findings' && (
                  <div className="space-y-4">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-3">
                      <div className="overflow-x-auto -mx-1 px-1">
                        <div
                          role="group"
                          aria-label="Filter clues"
                          className="inline-flex flex-nowrap sm:flex-wrap items-center gap-1 p-1 rounded-2xl bg-[#eef0f7] border border-[var(--color-border)]"
                        >
                          {(
                            [
                              ['main', `Main clues (${mainCluesCount})`],
                              ['all', `Everything (${active.report.findingsCount})`],
                              ['high_plus', 'Watch out'],
                              ['open', 'To check'],
                              ['accepted', 'Looks fine'],
                              ['fixed', 'Sorted out'],
                            ] as const
                          ).map(([key, label]) => (
                            <button
                              key={key}
                              type="button"
                              aria-pressed={filter === key}
                              onClick={() => setFilter(key)}
                              className={`min-h-[34px] px-3 py-1 rounded-xl text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                                filter === key
                                  ? 'bg-white text-slate-900 font-semibold shadow-xs'
                                  : 'text-slate-600 hover:text-slate-900'
                              }`}
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <input
                        type="text"
                        aria-label="Search clues"
                        value={searchText}
                        onChange={(e) => setSearchText(e.target.value)}
                        placeholder="Search clues…"
                        className="h-10 px-3.5 rounded-xl bg-white border border-[var(--color-border)] focus:border-indigo-600 text-xs text-slate-900 placeholder:text-slate-500 w-full sm:w-64"
                      />
                    </div>

                    {filteredFindings.length === 0 ? (
                      <div className="rounded-2xl border border-[var(--color-border)] bg-white p-10 text-center text-sm text-slate-600">
                        No clues match this filter. Try clicking &ldquo;Everything&rdquo; above.
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {filteredFindings.map((f) => {
                          const human = describeFindingForHumans(f);
                          const draft = drafts[f.id] ?? {
                            status:
                              f.status === 'accepted' || f.status === 'fixed' ? f.status : 'open',
                            riskNote: f.riskNote ?? '',
                          };
                          const isHandled = f.status === 'fixed' || f.status === 'accepted';
                          return (
                            <article
                              key={f.id}
                              className={`rounded-2xl border bg-white p-5 space-y-4 ${
                                human.urgencyTone === 'danger' && !isHandled
                                  ? 'border-rose-200'
                                  : 'border-[var(--color-border)]'
                              }`}
                            >
                              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                                <div className="space-y-2 min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-2 text-xs">
                                    {human.urgencyTone === 'danger' && !isHandled ? (
                                      <span className="inline-flex items-center gap-1 font-semibold text-rose-700">
                                        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                                        {human.urgencyLabel}
                                      </span>
                                    ) : isHandled ? (
                                      <span className="inline-flex items-center gap-1 font-semibold text-emerald-700">
                                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                        {friendlyStatusLabel(f.status)}
                                      </span>
                                    ) : (
                                      <span
                                        className={`inline-flex items-center gap-1 font-medium ${
                                          human.urgencyTone === 'warning' ? 'text-amber-700' : 'text-slate-600'
                                        }`}
                                      >
                                        <Info className="h-3.5 w-3.5" aria-hidden="true" />
                                        {human.urgencyLabel}
                                      </span>
                                    )}
                                    <span aria-hidden="true" className="text-slate-300">·</span>
                                    <span className="text-slate-600 font-medium">{human.category}</span>
                                    {f.platform && (
                                      <>
                                        <span aria-hidden="true" className="text-slate-300">·</span>
                                        <span className="text-slate-600">{f.platform}</span>
                                      </>
                                    )}
                                  </div>

                                  <h3 className="text-base font-bold text-slate-900">{human.title}</h3>

                                  <p className="text-sm text-slate-700 leading-relaxed">{human.plainSummary}</p>

                                  <div className="rounded-xl bg-[#f5f6fb] border border-[var(--color-border)] px-3.5 py-2.5 text-xs space-y-1">
                                    <div className="text-slate-500 font-medium">What was spotted</div>
                                    {f.url ? (
                                      <a
                                        href={f.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="font-mono text-indigo-700 hover:text-indigo-800 underline underline-offset-2 wrap-anywhere inline-flex items-center gap-1"
                                      >
                                        <span>{f.value}</span>
                                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                                      </a>
                                    ) : (
                                      <div className="font-mono text-slate-900 wrap-anywhere">{f.value}</div>
                                    )}
                                  </div>

                                  <p className="text-xs text-slate-700 leading-relaxed">
                                    <strong className="font-semibold text-slate-900">What you can do:</strong>{' '}
                                    {human.actionAdvice}
                                  </p>

                                  <details className="text-xs text-slate-600 pt-1">
                                    <summary className="cursor-pointer hover:text-slate-900 font-medium select-none">
                                      Technical detail
                                    </summary>
                                    <div className="mt-2 font-mono text-[11px] text-slate-700 bg-[#f5f6fb] border border-[var(--color-border)] rounded-xl p-3 space-y-1 wrap-anywhere">
                                      <div>Signal: {f.type} · Source: {f.source}</div>
                                      {f.evidence && <div>Evidence: {f.evidence}</div>}
                                    </div>
                                  </details>
                                </div>

                                <div className="lg:w-64 shrink-0 border-t lg:border-t-0 lg:border-l border-slate-100 pt-3 lg:pt-0 lg:pl-5 space-y-2">
                                  <div className="text-xs font-semibold text-slate-800">Mark this clue</div>
                                  <div className="flex items-center gap-2">
                                    <select
                                      aria-label={`Progress status for ${human.title}`}
                                      value={draft.status}
                                      onChange={(e) =>
                                        setDrafts((prev) => ({
                                          ...prev,
                                          [f.id]: {
                                            ...draft,
                                            status: e.target.value as 'open' | 'accepted' | 'fixed',
                                          },
                                        }))
                                      }
                                      className="flex-1 h-9 rounded-xl bg-[#f5f6fb] border border-[var(--color-border)] px-2.5 text-xs font-medium text-slate-800 focus:border-indigo-600 cursor-pointer"
                                    >
                                      <option value="open">To check</option>
                                      <option value="accepted">Looks fine to me</option>
                                      <option value="fixed">Sorted out</option>
                                    </select>
                                    <button
                                      type="button"
                                      disabled={savingId === f.id}
                                      onClick={() => handleSaveTriage(f)}
                                      className="h-9 px-3.5 rounded-xl bg-indigo-700 hover:bg-indigo-800 disabled:bg-slate-200 text-xs font-semibold text-white cursor-pointer disabled:text-slate-500 transition-colors"
                                    >
                                      {savingId === f.id ? 'Saving…' : 'Save'}
                                    </button>
                                  </div>
                                  <input
                                    type="text"
                                    aria-label={`Personal note for ${human.title}`}
                                    maxLength={1000}
                                    value={draft.riskNote}
                                    onChange={(e) =>
                                      setDrafts((prev) => ({
                                        ...prev,
                                        [f.id]: { ...draft, riskNote: e.target.value },
                                      }))
                                    }
                                    placeholder="Add a reminder note…"
                                    className="w-full h-9 rounded-xl bg-[#f5f6fb] border border-[var(--color-border)] focus:bg-white focus:border-indigo-600 px-3 text-xs text-slate-900 placeholder:text-slate-500"
                                  />
                                </div>
                              </div>
                            </article>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}

            {!scanning && !active && history.length > 0 && (
              <section className="space-y-4 pt-2">
                <div className="flex items-center justify-between">
                  <h2 className="text-base font-bold text-slate-900">Recent lookups</h2>
                  <button
                    type="button"
                    onClick={() => setNav('history')}
                    className="text-xs font-semibold text-indigo-700 hover:text-indigo-800 cursor-pointer"
                  >
                    See all saved history
                  </button>
                </div>
                <ScanHistoryView
                  scans={history.slice(0, 5)}
                  cases={cases.slice(0, 5)}
                  activeScanId={null}
                  activeCaseId={activeDossier?.caseRecord.id ?? null}
                  onOpen={handleOpenScan}
                  onDelete={handleDeleteScan}
                  onOpenCase={handleOpenCase}
                  onDeleteCase={handleDeleteCase}
                  onStartNew={() => {
                    setNav('scanner');
                    requestAnimationFrame(() => inputRef.current?.focus());
                  }}
                />
              </section>
            )}
          </>
        )}

        {nav === 'wayback' && (
          <WaybackPanel
            mode="standalone"
            onPivot={(target, type, mode) =>
              executeScan(target, type, mode, activeDossier?.caseRecord.id ?? null)
            }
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
          <section className="space-y-6">
            <div className="space-y-1.5">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 text-balance">
                My saved history
              </h1>
              <p className="text-sm text-slate-600">
                {storageBackend === 'postgres'
                  ? 'Every lookup you run is saved privately in your PostgreSQL database.'
                  : 'Every lookup you run is saved privately on this device so you can check back anytime.'}
              </p>
            </div>
            <ScanHistoryView
              scans={history}
              cases={cases}
              activeScanId={active?.scan.id ?? null}
              activeCaseId={activeDossier?.caseRecord.id ?? null}
              onOpen={handleOpenScan}
              onDelete={handleDeleteScan}
              onOpenCase={handleOpenCase}
              onDeleteCase={handleDeleteCase}
              onStartNew={() => {
                setNav('scanner');
                requestAnimationFrame(() => inputRef.current?.focus());
              }}
            />
          </section>
        )}
      </main>

      <nav
        aria-label="Mobile navigation"
        className="no-print sm:hidden fixed bottom-0 left-0 right-0 z-40 h-16 bg-white/95 backdrop-blur-md border-t border-[var(--color-border)] grid grid-cols-4 items-center px-2"
      >
        <button
          type="button"
          aria-current={nav === 'scanner' ? 'page' : undefined}
          onClick={() => setNav('scanner')}
          className={`min-h-[48px] flex flex-col items-center justify-center gap-0.5 rounded-xl cursor-pointer transition-colors ${
            nav === 'scanner' ? 'text-indigo-700 font-semibold' : 'text-slate-600'
          }`}
        >
          <Search className="h-5 w-5" aria-hidden="true" />
          <span className="text-[11px] leading-tight whitespace-nowrap">Lookup</span>
        </button>
        <button
          type="button"
          aria-current={nav === 'wayback' ? 'page' : undefined}
          onClick={() => setNav('wayback')}
          className={`min-h-[48px] flex flex-col items-center justify-center gap-0.5 rounded-xl cursor-pointer transition-colors ${
            nav === 'wayback' ? 'text-indigo-700 font-semibold' : 'text-slate-600'
          }`}
        >
          <Archive className="h-5 w-5" aria-hidden="true" />
          <span className="text-[11px] leading-tight whitespace-nowrap">Archive</span>
        </button>
        <button
          type="button"
          aria-current={nav === 'ai' ? 'page' : undefined}
          onClick={() => {
            setNav('ai');
            loadAiMeta();
          }}
          className={`min-h-[48px] flex flex-col items-center justify-center gap-0.5 rounded-xl cursor-pointer transition-colors ${
            nav === 'ai' ? 'text-indigo-700 font-semibold' : 'text-slate-600'
          }`}
        >
          <Sparkles className="h-5 w-5" aria-hidden="true" />
          <span className="text-[11px] leading-tight whitespace-nowrap">Sidekick</span>
        </button>
        <button
          type="button"
          aria-current={nav === 'history' ? 'page' : undefined}
          onClick={() => {
            setNav('history');
            loadHistory();
          }}
          className={`min-h-[48px] flex flex-col items-center justify-center gap-0.5 rounded-xl cursor-pointer transition-colors ${
            nav === 'history' ? 'text-indigo-700 font-semibold' : 'text-slate-600'
          }`}
        >
          <History className="h-5 w-5" aria-hidden="true" />
          <span className="text-[11px] leading-tight whitespace-nowrap">History</span>
        </button>
      </nav>

      {active && (
        <article className="print-only max-w-4xl mx-auto p-6 text-slate-900 bg-white space-y-5 text-xs">
          <header className="border-b-2 border-slate-900 pb-3">
            <div className="text-[11px] font-medium text-slate-600">
              Exposure Audit — Personal Digital Footprint Summary
            </div>
            <h1 className="text-xl font-bold mt-1">
              {activeDossier ? activeDossier.caseRecord.title : active.scan.inputValue}
            </h1>
            <p className="text-[11px] text-slate-600 mt-1">
              Looked up: <span className="font-mono">{activeDossier?.caseRecord.rootTarget ?? active.scan.inputValue}</span> · Created:{' '}
              {new Date().toLocaleString()}
            </p>
          </header>

          <section className="grid grid-cols-4 gap-2">
            <div className="border border-slate-300 p-2">
              <div className="text-[10px] text-slate-500">Connected items</div>
              <div className="text-base font-bold">{activeDossier?.report.targetsCount ?? 1}</div>
            </div>
            <div className="border border-slate-300 p-2">
              <div className="text-[10px] text-slate-500">Watch out</div>
              <div className="text-base font-bold text-rose-700">
                {(activeDossier?.report.counts ?? active.report.counts).critical +
                  (activeDossier?.report.counts ?? active.report.counts).high}
              </div>
            </div>
            <div className="border border-slate-300 p-2">
              <div className="text-[10px] text-slate-500">Worth a peek</div>
              <div className="text-base font-bold text-amber-700">
                {(activeDossier?.report.counts ?? active.report.counts).medium +
                  (activeDossier?.report.counts ?? active.report.counts).low}
              </div>
            </div>
            <div className="border border-slate-300 p-2">
              <div className="text-[10px] text-slate-500">Total clues</div>
              <div className="text-base font-bold">
                {(activeDossier?.report ?? active.report).findingsCount}
              </div>
            </div>
          </section>

          {activeDossier && activeDossier.report.targets.length > 0 && (
            <section className="print-avoid-break space-y-1.5">
              <h2 className="text-sm font-semibold border-b border-slate-300 pb-1">
                Connected targets ({activeDossier.report.targetsCount})
              </h2>
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="bg-slate-100">
                    <th className="border border-slate-300 px-2 py-1">Target</th>
                    <th className="border border-slate-300 px-2 py-1">Type</th>
                    <th className="border border-slate-300 px-2 py-1">Checks</th>
                  </tr>
                </thead>
                <tbody>
                  {activeDossier.report.targets.map((t) => (
                    <tr key={`${t.inputType}:${t.inputValue}`}>
                      <td className="border border-slate-300 px-2 py-1 font-mono">{t.inputValue}</td>
                      <td className="border border-slate-300 px-2 py-1">{friendlyTargetTypeLabel(t.inputType)}</td>
                      <td className="border border-slate-300 px-2 py-1">{t.scanCount}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {(activeDossier?.aiRuns.length ? activeDossier.aiRuns : active.ai ? [active.ai] : []).map((aiRun) => (
            <section key={aiRun.scanId} className="print-avoid-break border border-slate-300 bg-slate-50 p-3 space-y-1">
              <div className="font-semibold">AI Sidekick Summary ({aiRun.model})</div>
              <p className="whitespace-pre-wrap leading-relaxed">{aiRun.summary}</p>
            </section>
          ))}

          <section className="space-y-1.5">
            <h2 className="text-sm font-semibold border-b border-slate-300 pb-1">
              All Clues ({(activeDossier?.report ?? active.report).findingsCount})
            </h2>
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="bg-slate-100">
                  <th className="border border-slate-300 px-2 py-1">#</th>
                  <th className="border border-slate-300 px-2 py-1">Priority</th>
                  <th className="border border-slate-300 px-2 py-1">Checked</th>
                  <th className="border border-slate-300 px-2 py-1">Clue</th>
                  <th className="border border-slate-300 px-2 py-1">Detail</th>
                  <th className="border border-slate-300 px-2 py-1">What you can do</th>
                </tr>
              </thead>
              <tbody>
                {(activeDossier?.report ?? active.report).findings.map((f) => {
                  const human = describeFindingForHumans(f);
                  return (
                    <tr key={f.id} className="print-avoid-break">
                      <td className="border border-slate-300 px-2 py-1">{f.rank}</td>
                      <td className="border border-slate-300 px-2 py-1">{human.urgencyLabel}</td>
                      <td className="border border-slate-300 px-2 py-1 font-mono">{f.inputValue}</td>
                      <td className="border border-slate-300 px-2 py-1 font-medium">{human.title}</td>
                      <td className="border border-slate-300 px-2 py-1 font-mono break-all">{f.value}</td>
                      <td className="border border-slate-300 px-2 py-1">{human.actionAdvice}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </section>
        </article>
      )}
    </div>
  );
}
