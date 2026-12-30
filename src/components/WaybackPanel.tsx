import { type FormEvent, useEffect, useMemo, useState } from 'react';
import {
  Archive,
  ExternalLink,
  FileWarning,
  Globe,
  Loader2,
  Mail,
  Search,
  X,
} from 'lucide-react';
import {
  scanApi,
  type OsintInspectResult,
  type RankedScanFinding,
  type WaybackDiscoveryResult,
  type WaybackEntry,
} from '../api';
import type { ScanInputType } from '../shared/detect';

interface WaybackPanelProps {
  mode: 'standalone' | 'embedded';
  initialTarget?: string;
  initialType?: 'domain' | 'username';
  scanFindings?: RankedScanFinding[];
  onPivot: (target: string, type: ScanInputType | undefined, mode: 'passive' | 'ai') => void;
}

type WaybackFilter = 'all' | 'leaked_file' | 'snapshot';

function buildEntriesFromScanFindings(findings: RankedScanFinding[]): WaybackEntry[] {
  return findings
    .filter((f) => f.type === 'wayback_leaked_file' || f.type === 'wayback_archived_page')
    .map((f) => {
      const snapshotLink = f.url || f.metadata?.links?.find((l) => l.label.includes('Wayback'))?.url || f.value;
      const origUrl = f.metadata?.website || f.value;
      const tsMatch = snapshotLink.match(/web\.archive\.org\/web\/(\d{4,14})/i);
      const isLeaked = f.type === 'wayback_leaked_file';
      return {
        url: origUrl,
        snapshotUrl: snapshotLink,
        timestamp: tsMatch?.[1] ?? '',
        archivedAt: f.metadata?.joinedAt || 'archived',
        statusCode: String(f.metadata?.stats?.find((s) => s.label === 'HTTP')?.value ?? '—'),
        mimeType: '',
        category: isLeaked ? 'leaked_file' : 'snapshot',
        leakedReason: isLeaked ? f.metadata?.displayName || 'Sensitive / leaked path' : null,
        riskLevel: f.severity === 'high' ? 'high' : isLeaked ? 'medium' : 'info',
        platform: f.platform,
      };
    });
}

export function WaybackPanel({
  mode,
  initialTarget = '',
  initialType,
  scanFindings = [],
  onPivot,
}: WaybackPanelProps) {
  const [target, setTarget] = useState(initialTarget);
  const [targetType, setTargetType] = useState<'auto' | 'domain' | 'username'>(initialType ?? 'auto');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WaybackDiscoveryResult | null>(null);
  const [filter, setFilter] = useState<WaybackFilter>('all');
  const [search, setSearch] = useState('');

  const [inspectingUrl, setInspectingUrl] = useState<string | null>(null);
  const [inspectData, setInspectData] = useState<OsintInspectResult | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);

  useEffect(() => {
    setTarget(initialTarget);
    setTargetType(initialType ?? 'auto');
    setResult(null);
    setError(null);
    setInspectingUrl(null);
    setInspectData(null);
    setInspectError(null);
  }, [initialTarget, initialType]);

  const embeddedEntries = useMemo(
    () => (mode === 'embedded' ? buildEntriesFromScanFindings(scanFindings) : []),
    [mode, scanFindings],
  );

  const embeddedUnknownNote = useMemo(
    () => scanFindings.find((f) => f.type === 'wayback_check_unknown')?.value ?? null,
    [scanFindings],
  );

  const activeEntries = result ? result.entries : embeddedEntries;

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activeEntries.filter((entry) => {
      if (filter !== 'all' && entry.category !== filter) return false;
      if (q) {
        const hay = `${entry.url} ${entry.leakedReason ?? ''} ${entry.platform ?? ''} ${entry.archivedAt}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeEntries, filter, search]);

  const leakedTotal = result
    ? result.leakedCount
    : activeEntries.filter((e) => e.category === 'leaked_file').length;
  const snapshotTotal = result
    ? result.snapshotCount
    : activeEntries.filter((e) => e.category === 'snapshot').length;

  async function runDiscovery(overrideTarget?: string, overrideType?: 'auto' | 'domain' | 'username') {
    const queryValue = (overrideTarget ?? target).trim();
    if (!queryValue) {
      setError('Enter a domain or username to search Wayback Machine.');
      return;
    }
    const chosenType = overrideType ?? targetType;
    setLoading(true);
    setError(null);
    setInspectData(null);
    setInspectError(null);
    try {
      const data = await scanApi.discoverWayback(
        queryValue,
        chosenType === 'auto' ? undefined : chosenType,
        120,
      );
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Wayback Machine lookup failed.');
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    runDiscovery();
  }

  async function inspectEntry(entry: WaybackEntry) {
    setInspectingUrl(entry.snapshotUrl);
    setInspectData(null);
    setInspectError(null);
    try {
      const data = await scanApi.inspectEntity({
        platform: 'wayback',
        value: entry.url,
        url: entry.snapshotUrl,
      });
      setInspectData(data);
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : 'Could not inspect Wayback snapshot.');
    }
  }

  const showInspector = Boolean(inspectingUrl && (inspectData || inspectError || (!inspectData && !inspectError)));

  return (
    <div className="space-y-5">
      {mode === 'standalone' ? (
        <section className="space-y-4">
          <div className="space-y-1">
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
              Wayback Machine discovery
            </h1>
            <p className="text-sm text-slate-400 max-w-3xl">
              Query the Internet Archive CDX index to uncover historical URLs, archived web pages, and potentially leaked files (.env, .git, backups, SQL dumps, admin paths) for any domain or username.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-2.5">
            <div className="relative flex-1">
              <Archive className="h-4 w-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                aria-label="Wayback domain or username"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="example.com or octocat"
                className="w-full h-11 pl-10 pr-4 bg-slate-900 border border-slate-700 focus:border-emerald-500 focus:outline-none text-sm font-mono text-slate-100 placeholder:text-slate-500"
              />
            </div>

            <select
              aria-label="Wayback target type"
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as 'auto' | 'domain' | 'username')}
              className="h-11 px-3 bg-slate-900 border border-slate-700 focus:border-emerald-500 focus:outline-none text-xs font-medium text-slate-200 shrink-0"
            >
              <option value="auto">Auto-detect</option>
              <option value="domain">Domain</option>
              <option value="username">Username</option>
            </select>

            <button
              type="submit"
              disabled={loading || !target.trim()}
              className="h-11 px-5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-sm font-medium transition-colors inline-flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
              {loading ? 'Searching archives…' : 'Discover archives'}
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <span className="text-slate-500">Examples:</span>
            {[
              { label: 'example.com', type: 'domain' as const },
              { label: 'octocat', type: 'username' as const },
            ].map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => {
                  setTarget(sample.label);
                  setTargetType(sample.type);
                }}
                className="font-mono text-slate-300 hover:text-emerald-400 cursor-pointer"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </section>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-3 border border-slate-800 bg-slate-900/50 p-4">
          <div className="space-y-0.5">
            <h3 className="text-sm font-medium text-slate-100">
              Wayback Machine historical discovery for{' '}
              <span className="font-mono text-emerald-300">{initialTarget}</span>
            </h3>
            <p className="text-xs text-slate-400">
              {result
                ? `Loaded full CDX archive (${result.totalReturned} unique archived URLs)`
                : embeddedEntries.length > 0
                  ? `Showing top ${embeddedEntries.length} archived URLs from passive scan — load the full index to inspect up to 120 snapshots and leaked files.`
                  : 'Fetch up to 120 historical URLs, snapshots, and leaked file candidates from the Wayback CDX index.'}
            </p>
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={() => runDiscovery(initialTarget, initialType)}
            className="px-3.5 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Archive className="h-3.5 w-3.5" />}
            {loading ? 'Fetching CDX index…' : result ? 'Refresh CDX index' : 'Fetch full Wayback index'}
          </button>
        </div>
      )}

      {error && (
        <div role="alert" className="border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {!result && embeddedUnknownNote && (
        <div className="border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-200">
          {embeddedUnknownNote}
        </div>
      )}

      {result && result.status === 'unknown' && (
        <div className="border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-xs text-amber-200">
          {result.error || 'Wayback Machine CDX was unavailable or rate-limited (status: unknown).'}
        </div>
      )}

      {(result || activeEntries.length > 0) && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-500">Archived URLs</div>
              <div className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                {activeEntries.length}
              </div>
            </div>
            <div className="border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-500">Leaked / sensitive</div>
              <div className={`font-mono text-lg font-semibold tabular-nums ${leakedTotal > 0 ? 'text-orange-400' : 'text-slate-100'}`}>
                {leakedTotal}
              </div>
            </div>
            <div className="border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-500">Web snapshots</div>
              <div className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                {snapshotTotal}
              </div>
            </div>
            <div className="border border-slate-800 bg-slate-900/50 px-3.5 py-2.5">
              <div className="text-[11px] text-slate-500">CDX status</div>
              <div className="font-mono text-sm font-medium text-emerald-400 pt-1">
                {result ? `${result.status} (${result.targetType})` : 'from scan'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-0.5 bg-slate-900 border border-slate-800">
              {(
                [
                  ['all', `All (${activeEntries.length})`],
                  ['leaked_file', `Leaked files (${leakedTotal})`],
                  ['snapshot', `Snapshots (${snapshotTotal})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium whitespace-nowrap cursor-pointer ${
                    filter === key ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <input
              type="text"
              aria-label="Filter archived URLs"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter URLs or paths…"
              className="h-8 px-3 bg-slate-900 border border-slate-800 focus:border-emerald-500 focus:outline-none text-xs text-slate-200 placeholder:text-slate-500 w-60"
            />
          </div>

          <div className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
            {filteredEntries.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No archived URLs match the current filter.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 font-medium">
                  <tr>
                    <th className="px-4 py-3">Category</th>
                    <th className="px-4 py-3">Archived URL</th>
                    <th className="px-4 py-3">Captured</th>
                    <th className="px-4 py-3">HTTP</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 align-top">
                  {filteredEntries.map((entry) => {
                    const isLeaked = entry.category === 'leaked_file';
                    const isSelected = inspectingUrl === entry.snapshotUrl;
                    return (
                      <tr
                        key={`${entry.snapshotUrl}-${entry.url}`}
                        className={`transition-colors ${
                          isSelected ? 'bg-emerald-950/20' : 'hover:bg-slate-800/30'
                        }`}
                      >
                        <td className="px-4 py-3 whitespace-nowrap">
                          {isLeaked ? (
                            <span
                              className={`inline-flex items-center gap-1 font-mono font-medium ${
                                entry.riskLevel === 'high' ? 'text-rose-400' : 'text-orange-400'
                              }`}
                            >
                              <FileWarning className="h-3.5 w-3.5 shrink-0" />
                              leaked ({entry.riskLevel})
                            </span>
                          ) : (
                            <span className="font-mono text-sky-300">snapshot</span>
                          )}
                        </td>
                        <td className="px-4 py-3 min-w-[280px] max-w-md">
                          <div className="font-mono text-slate-200 break-all">{entry.url}</div>
                          {entry.leakedReason && (
                            <div className="text-[11px] text-orange-300 mt-0.5">{entry.leakedReason}</div>
                          )}
                          {entry.platform && (
                            <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                              prefix: {entry.platform}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">
                          {entry.archivedAt}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">
                          {entry.statusCode || '—'}
                          {entry.mimeType ? ` · ${entry.mimeType}` : ''}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => inspectEntry(entry)}
                              className="px-2.5 py-1 border border-slate-700 hover:border-emerald-500 text-[11px] font-medium text-emerald-300 cursor-pointer"
                            >
                              Inspect snapshot
                            </button>
                            <a
                              href={entry.snapshotUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-2 py-1 border border-slate-800 hover:border-slate-600 text-[11px] font-mono text-slate-300 inline-flex items-center gap-1"
                            >
                              Archive
                              <ExternalLink className="h-3 w-3" />
                            </a>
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

      {showInspector && (
        <section
          aria-label="Wayback snapshot inspector"
          className="border border-emerald-500/50 bg-slate-900/90 p-5 space-y-4"
        >
          <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-3">
            <div className="min-w-0 space-y-1">
              <div className="font-mono text-[11px] uppercase tracking-wider text-emerald-400">
                {inspectData?.subtitle ?? 'Wayback Snapshot Inspector'}
              </div>
              <h4 className="text-base font-semibold text-slate-100 break-words">
                {inspectData?.title ?? inspectingUrl}
              </h4>
            </div>
            <button
              type="button"
              aria-label="Close snapshot inspector"
              onClick={() => {
                setInspectingUrl(null);
                setInspectData(null);
                setInspectError(null);
              }}
              className="p-1.5 border border-slate-700 hover:border-slate-500 text-slate-300 cursor-pointer shrink-0"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {!inspectData && !inspectError && (
            <div className="flex items-center gap-2 text-xs text-slate-300 py-2">
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              Fetching archived snapshot content and extracting historical entities…
            </div>
          )}

          {inspectError && (
            <div className="border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
              {inspectError}
            </div>
          )}

          {inspectData && (
            <div className="space-y-4">
              <p className="text-sm text-slate-300">{inspectData.summary}</p>

              {inspectData.details.length > 0 && (
                <dl className="grid grid-cols-1 gap-2 text-xs border-t border-slate-800 pt-3">
                  {inspectData.details.map((d) => (
                    <div key={d.label} className="space-y-0.5">
                      <dt className="text-slate-500 font-mono text-[11px]">{d.label}</dt>
                      <dd className="text-slate-200 break-words font-mono text-[11px] bg-[#0b0f17] border border-slate-800 p-2.5">
                        {d.value}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}

              {inspectData.emails.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Mail className="h-3.5 w-3.5 text-emerald-400" />
                    Archived emails extracted ({inspectData.emails.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.emails.map((em) => (
                      <button
                        key={em.email}
                        type="button"
                        onClick={() => onPivot(em.email, 'email', 'passive')}
                        className="px-2.5 py-1 border border-slate-700 hover:border-emerald-500 bg-[#0b0f17] text-xs font-mono text-emerald-300 cursor-pointer"
                      >
                        {em.email} · Pivot
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.pivots.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Globe className="h-3.5 w-3.5 text-slate-400" />
                    Pivot to archived entities
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.pivots.map((p) => (
                      <button
                        key={`${p.type}-${p.value}`}
                        type="button"
                        onClick={() => onPivot(p.value, p.type, 'passive')}
                        className="px-2.5 py-1 border border-slate-700 hover:border-emerald-500 bg-[#0b0f17] text-xs font-mono text-slate-200 hover:text-emerald-300 cursor-pointer"
                      >
                        {p.type}: {p.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
