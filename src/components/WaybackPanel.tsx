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
import { friendlyTargetTypeLabel } from '../utils/plainEnglish';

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
        leakedReason: isLeaked ? f.metadata?.displayName || 'Sensitive or backup-looking file' : null,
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

  useEffect(() => {
    if (!inspectingUrl) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setInspectingUrl(null);
        setInspectData(null);
        setInspectError(null);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [inspectingUrl]);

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
      setError('Enter a website address or username to look up saved pages.');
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
      setError(err instanceof Error ? err.message : 'Old page lookup failed.');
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
      setInspectError(err instanceof Error ? err.message : 'Could not open saved snapshot details.');
    }
  }

  const showInspector = Boolean(inspectingUrl);

  return (
    <div className="space-y-6">
      {mode === 'standalone' ? (
        <section className="rounded-3xl border border-black/[0.08] bg-white p-6 sm:p-7 space-y-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="space-y-1.5">
            <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-zinc-950 text-balance">
              Time Machine — Old &amp; Deleted Pages
            </h1>
            <p className="text-sm text-zinc-600 max-w-3xl leading-relaxed">
              See older versions of a website or username profile saved over the years—including forgotten backup files or pages that were later deleted.
            </p>
          </div>

          <form onSubmit={handleSubmit} noValidate className="flex flex-col sm:flex-row gap-2.5">
            <div className="relative flex-1 min-w-0">
              <Archive className="h-4 w-4 text-zinc-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <input
                type="text"
                aria-label="Website or username to search in archive"
                aria-invalid={Boolean(error)}
                value={target}
                onChange={(e) => {
                  setTarget(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="Website (example.com) or @username"
                className="w-full h-12 pl-10 pr-4 rounded-xl bg-zinc-100/80 border border-black/[0.08] focus:bg-white focus:border-zinc-950 text-sm text-zinc-950 placeholder:text-zinc-400"
              />
            </div>

            <select
              aria-label="Choose website or username"
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as 'auto' | 'domain' | 'username')}
              className="h-12 px-3.5 rounded-xl bg-zinc-100/80 border border-black/[0.08] focus:bg-white focus:border-zinc-950 text-sm font-medium text-zinc-800 shrink-0 cursor-pointer"
            >
              <option value="auto">Anything</option>
              <option value="domain">Website</option>
              <option value="username">Username</option>
            </select>

            <button
              type="submit"
              disabled={loading}
              className="h-12 px-6 rounded-xl bg-zinc-950 hover:bg-zinc-800 disabled:bg-zinc-200 disabled:text-zinc-500 text-white text-sm font-semibold transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <Search className="h-4 w-4" aria-hidden="true" />}
              {loading ? 'Looking back…' : 'Search Time Machine'}
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-600">
            <span>Try an example:</span>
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
                  if (error) setError(null);
                }}
                className="px-2.5 py-1 rounded-lg bg-zinc-100/80 hover:bg-zinc-200/70 text-zinc-800 font-mono transition-colors cursor-pointer"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </section>
      ) : (
        <div className="rounded-2xl border border-black/[0.08] bg-white p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="font-display text-base font-semibold text-zinc-950">
              Time Machine snapshots for <span className="font-mono text-blue-600">{initialTarget}</span>
            </h3>
            <p className="text-sm text-zinc-600">
              {result
                ? `Loaded ${result.totalReturned} saved pages from the Internet Archive.`
                : embeddedEntries.length > 0
                  ? `Showing ${embeddedEntries.length} sample snapshots found during your lookup. Load more to browse up to 120 older pages.`
                  : 'Browse up to 120 older web pages and files saved over time.'}
            </p>
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={() => runDiscovery(initialTarget, initialType)}
            className="min-h-[40px] px-4 py-2 rounded-xl text-xs font-semibold bg-zinc-950 hover:bg-zinc-800 disabled:bg-zinc-200 disabled:text-zinc-500 text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <Archive className="h-3.5 w-3.5" aria-hidden="true" />}
            {loading ? 'Loading history…' : result ? 'Refresh snapshots' : 'Load full Time Machine'}
          </button>
        </div>
      )}

      {error && (
        <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      {!result && embeddedUnknownNote && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          {embeddedUnknownNote}
        </div>
      )}

      {result && result.status === 'unknown' && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          {result.error || 'The Internet Archive did not respond in time. Try again in a moment.'}
        </div>
      )}

      {(result || activeEntries.length > 0) && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-2xl border border-black/[0.08] bg-white px-4 py-3">
              <div className="text-xs text-zinc-500">Saved pages</div>
              <div className="font-display text-xl font-semibold text-zinc-950 tabular-nums mt-0.5">
                {activeEntries.length}
              </div>
            </div>
            <div className="rounded-2xl border border-black/[0.08] bg-white px-4 py-3">
              <div className="text-xs text-zinc-500">Sensitive files</div>
              <div className={`font-display text-xl font-semibold tabular-nums mt-0.5 ${leakedTotal > 0 ? 'text-rose-700' : 'text-zinc-950'}`}>
                {leakedTotal}
              </div>
            </div>
            <div className="rounded-2xl border border-black/[0.08] bg-white px-4 py-3">
              <div className="text-xs text-zinc-500">Normal snapshots</div>
              <div className="font-display text-xl font-semibold text-zinc-950 tabular-nums mt-0.5">
                {snapshotTotal}
              </div>
            </div>
            <div className="rounded-2xl border border-black/[0.08] bg-white px-4 py-3">
              <div className="text-xs text-zinc-500">Archive status</div>
              <div className="text-sm font-semibold text-blue-600 pt-1.5">
                {result ? (result.status === 'ok' ? 'Connected' : 'Partial / Timed out') : 'From summary'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div role="group" aria-label="Filter archived pages" className="flex flex-wrap items-center gap-1 p-1 rounded-2xl bg-zinc-100 border border-black/[0.08]">
              {(
                [
                  ['all', `All (${activeEntries.length})`],
                  ['leaked_file', `Sensitive files (${leakedTotal})`],
                  ['snapshot', `Regular pages (${snapshotTotal})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={filter === key}
                  onClick={() => setFilter(key)}
                  className={`min-h-[34px] px-3 py-1 rounded-xl text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
                    filter === key ? 'bg-white text-zinc-950 font-semibold shadow-xs' : 'text-zinc-600 hover:text-zinc-950'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <input
              type="text"
              aria-label="Filter saved pages"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search saved page links…"
              className="h-10 px-3.5 rounded-xl bg-white border border-black/[0.08] focus:border-zinc-950 text-xs text-zinc-950 placeholder:text-zinc-400 w-full sm:w-64"
            />
          </div>

          <div className="rounded-2xl border border-black/[0.08] bg-white overflow-x-auto">
            {filteredEntries.length === 0 ? (
              <div className="p-8 text-center text-sm text-zinc-600">
                No saved pages match that filter.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-black/[0.08] bg-zinc-50/90 text-zinc-600 font-semibold">
                  <tr>
                    <th className="px-4 py-3">Type</th>
                    <th className="px-4 py-3">Saved page address</th>
                    <th className="px-4 py-3">Date saved</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 align-top">
                  {filteredEntries.map((entry) => {
                    const isLeaked = entry.category === 'leaked_file';
                    const isSelected = inspectingUrl === entry.snapshotUrl;
                    return (
                      <tr
                        key={`${entry.snapshotUrl}-${entry.url}`}
                        className={`transition-colors ${
                          isSelected ? 'bg-blue-50/50' : 'hover:bg-zinc-50'
                        }`}
                      >
                        <td className="px-4 py-3 whitespace-nowrap">
                          {isLeaked ? (
                            <span
                              className={`inline-flex items-center gap-1 font-semibold ${
                                entry.riskLevel === 'high' ? 'text-rose-700' : 'text-amber-700'
                              }`}
                            >
                              <FileWarning className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              Sensitive file
                            </span>
                          ) : (
                            <span className="text-zinc-700 font-medium">Web page</span>
                          )}
                        </td>
                        <td className="px-4 py-3 min-w-[260px] max-w-md">
                          <div className="font-mono text-zinc-950 wrap-anywhere">{entry.url}</div>
                          {entry.leakedReason && (
                            <div className="text-xs text-amber-800 mt-0.5">{entry.leakedReason}</div>
                          )}
                          {entry.platform && (
                            <div className="text-xs text-zinc-500 mt-0.5">
                              Site section: {entry.platform}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-3 text-zinc-700 whitespace-nowrap tabular-nums">
                          {entry.archivedAt}
                        </td>
                        <td className="px-4 py-3 text-zinc-500 whitespace-nowrap tabular-nums">
                          {entry.statusCode || '—'}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => inspectEntry(entry)}
                              className="px-3 py-1.5 rounded-lg border border-black/[0.08] bg-white hover:border-zinc-950 text-xs font-medium text-zinc-950 cursor-pointer transition-colors"
                            >
                              Preview details
                            </button>
                            <a
                              href={entry.snapshotUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-3 py-1.5 rounded-lg border border-black/[0.08] hover:border-zinc-400 text-xs text-zinc-700 inline-flex items-center gap-1 transition-colors"
                            >
                              View copy
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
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
          aria-label="Saved page preview"
          className="rounded-2xl border border-zinc-950/30 bg-white p-6 space-y-4 shadow-[0_8px_24px_-12px_rgba(0,0,0,0.08)]"
        >
          <div className="flex items-start justify-between gap-4 border-b border-black/[0.08] pb-3">
            <div className="min-w-0 space-y-1">
              <div className="text-xs font-semibold text-blue-600">
                {inspectData?.subtitle ?? 'Saved Page Preview'}
              </div>
              <h4 className="font-display text-base font-semibold text-zinc-950 wrap-anywhere">
                {inspectData?.title ?? inspectingUrl}
              </h4>
            </div>
            <button
              type="button"
              aria-label="Close preview"
              onClick={() => {
                setInspectingUrl(null);
                setInspectData(null);
                setInspectError(null);
              }}
              className="min-h-[36px] min-w-[36px] rounded-xl inline-flex items-center justify-center p-1.5 border border-black/[0.08] hover:border-zinc-400 text-zinc-600 cursor-pointer shrink-0 transition-colors"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          {!inspectData && !inspectError && (
            <div className="flex items-center gap-2 text-sm text-zinc-600 py-2">
              <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none text-blue-600" aria-hidden="true" />
              Reading saved page details…
            </div>
          )}

          {inspectError && (
            <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800">
              {inspectError}
            </div>
          )}

          {inspectData && (
            <div className="space-y-4">
              <p className="text-sm text-zinc-700">{inspectData.summary}</p>

              {inspectData.details.length > 0 && (
                <dl className="grid grid-cols-1 gap-2.5 text-xs border-t border-black/[0.08] pt-3">
                  {inspectData.details.map((d) => (
                    <div key={d.label} className="space-y-1">
                      <dt className="text-zinc-500 font-medium">{d.label}</dt>
                      <dd className="text-zinc-800 wrap-anywhere font-mono bg-zinc-50 border border-black/[0.08] rounded-xl p-3">
                        {d.value}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}

              {inspectData.emails.length > 0 && (
                <div className="space-y-2 border-t border-black/[0.08] pt-3">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-950">
                    <Mail className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                    Emails found on this old page ({inspectData.emails.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.emails.map((em) => (
                      <button
                        key={em.email}
                        type="button"
                        onClick={() => onPivot(em.email, 'email', 'passive')}
                        className="px-3 py-1.5 rounded-xl border border-black/[0.08] hover:border-zinc-950 bg-zinc-50 text-xs font-mono text-zinc-950 cursor-pointer transition-colors"
                      >
                        {em.email} · Check email
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.pivots.length > 0 && (
                <div className="space-y-2 border-t border-black/[0.08] pt-3">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-950">
                    <Globe className="h-3.5 w-3.5 text-zinc-500" aria-hidden="true" />
                    Related clues found on this page
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.pivots.map((p) => (
                      <button
                        key={`${p.type}-${p.value}`}
                        type="button"
                        onClick={() => onPivot(p.value, p.type, 'passive')}
                        className="px-3 py-1.5 rounded-xl border border-black/[0.08] hover:border-zinc-950 bg-zinc-50 text-xs text-zinc-800 cursor-pointer transition-colors"
                      >
                        {friendlyTargetTypeLabel(p.type)}: <span className="font-mono">{p.label}</span>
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
