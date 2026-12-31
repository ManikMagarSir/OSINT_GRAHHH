import { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  ExternalLink,
  Globe,
  Loader2,
  Mail,
  MapPin,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { scanApi, type OsintInspectResult, type RankedScanFinding } from '../api';
import type { ScanInputType } from '../shared/detect';
import { describeFindingForHumans, friendlyTargetTypeLabel } from '../utils/plainEnglish';

interface OsintMediaCardsProps {
  findings: RankedScanFinding[];
  scanInputValue: string;
  scanInputType: ScanInputType;
  aiConfigured: boolean;
  onPivot: (target: string, type: ScanInputType | undefined, mode: 'passive' | 'ai') => void;
}

function getDisplayTitle(f: RankedScanFinding): string {
  if (f.type === 'wayback_leaked_file' || f.type === 'wayback_archived_page') {
    try {
      const parsed = new URL(f.metadata?.website || f.value);
      return `${parsed.hostname}${parsed.pathname}${parsed.search}`.slice(0, 72);
    } catch {
      return f.value;
    }
  }
  if (f.metadata?.displayName) return f.metadata.displayName;
  if (f.platform === 'website' && f.metadata?.pageTitle) return f.metadata.pageTitle;
  if (f.platform && f.type === 'username_profile_found') return f.platform;
  if (f.type === 'breach_record_exposed') return f.platform ? `${f.platform} data breach` : f.value;
  if (f.type === 'paste_leak_mention') return f.platform ? `${f.platform} leak` : f.value;
  if (f.type === 'ip_profile_intel') return `Server ${f.value}`;
  if (f.type === 'ip_open_ports') return 'Open server connections';
  if (f.type === 'ip_known_cve') return 'Outdated software alert';
  if (f.type === 'domain_favicon_hash') return 'Site icon match';
  if (f.type === 'tls_san_domains') return 'Shared security certificate';
  return describeFindingForHumans(f).title;
}

function getMonogram(f: RankedScanFinding): string {
  if (f.type === 'wayback_leaked_file') return 'OLD';
  if (f.type === 'wayback_archived_page') return 'ARC';
  if (f.type === 'ip_profile_intel' || f.type === 'ip_open_ports') return 'NET';
  if (f.type === 'ip_known_cve') return 'FIX';
  if (f.type === 'breach_record_exposed') return 'LEAK';
  if (f.type === 'paste_leak_mention') return 'TXT';
  if (f.type === 'domain_favicon_hash') return 'ICO';
  if (f.type === 'tls_san_domains') return 'SSL';
  const source = f.metadata?.displayName || f.platform || f.value || '?';
  return source.trim().slice(0, 2).toUpperCase();
}

function SafeImage({
  src,
  alt,
  fallback,
  className,
}: {
  src: string | null;
  alt: string;
  fallback: string;
  className: string;
}) {
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [src]);

  if (!src || failed) {
    return (
      <div
        aria-hidden="true"
        className={`${className} flex items-center justify-center bg-[#f5f6fb] text-slate-600 font-semibold text-xs select-none`}
      >
        {fallback}
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      loading="lazy"
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className={`${className} object-cover bg-[#f5f6fb]`}
    />
  );
}

export function OsintMediaCards({
  findings,
  scanInputValue,
  scanInputType,
  aiConfigured,
  onPivot,
}: OsintMediaCardsProps) {
  const [selected, setSelected] = useState<RankedScanFinding | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspectData, setInspectData] = useState<OsintInspectResult | null>(null);
  const inspectorRef = useRef<HTMLElement | null>(null);

  const cards = findings
    .filter(
      (f) =>
        f.type === 'username_profile_found' ||
        f.type === 'email_gravatar_public' ||
        f.type === 'domain_site_profile' ||
        f.type === 'domain_favicon_hash' ||
        f.type === 'tls_san_domains' ||
        f.type === 'bimi_present' ||
        f.type === 'ip_profile_intel' ||
        f.type === 'ip_open_ports' ||
        f.type === 'ip_known_cve' ||
        f.type === 'breach_record_exposed' ||
        f.type === 'paste_leak_mention' ||
        f.type === 'phone_region_intel' ||
        f.type === 'phone_web_mention' ||
        f.type === 'wayback_leaked_file' ||
        f.type === 'wayback_archived_page' ||
        Boolean(f.imageUrl) ||
        Boolean(f.metadata?.links?.length || f.metadata?.emails?.length),
    )
    .sort((a, b) => {
      const score = (f: RankedScanFinding): number => {
        if (
          f.type === 'ip_profile_intel' ||
          f.type === 'phone_region_intel' ||
          f.type === 'domain_site_profile' ||
          f.type === 'email_gravatar_public'
        ) {
          return 0;
        }
        if (f.type === 'breach_record_exposed' || f.type === 'ip_known_cve' || f.type === 'wayback_leaked_file') return 1;
        if (f.imageUrl || f.type === 'ip_open_ports' || f.type === 'domain_favicon_hash') return 2;
        if (f.type === 'phone_web_mention' || f.type === 'wayback_archived_page') return 4;
        return 3;
      };
      return score(a) - score(b);
    });

  useEffect(() => {
    setSelected(null);
    setInspectData(null);
    setInspectError(null);
  }, [scanInputValue, scanInputType]);

  useEffect(() => {
    if (!selected) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setSelected(null);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selected]);

  async function openCard(finding: RankedScanFinding) {
    setSelected(finding);
    setInspectData(null);
    setInspectError(null);
    setInspecting(true);
    requestAnimationFrame(() => {
      inspectorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
    try {
      const targetValue =
        finding.type === 'email_gravatar_public' && scanInputType === 'email'
          ? scanInputValue
          : finding.type === 'phone_region_intel' && scanInputType === 'phone'
            ? scanInputValue
            : finding.type === 'ip_profile_intel' && scanInputType === 'ip'
              ? scanInputValue
              : finding.type === 'domain_site_profile'
                ? scanInputValue
                : finding.value;

      const res = await scanApi.inspectEntity({
        platform: finding.platform,
        inputType: finding.inputType,
        value: targetValue,
        url: finding.url,
      });
      setInspectData(res);
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : 'Could not load extra details.');
    } finally {
      setInspecting(false);
    }
  }

  function getAiTarget(finding: RankedScanFinding): string {
    if (finding.url && finding.platform === 'github') {
      const match = finding.url.match(/github\.com\/([^/?#]+)/i);
      if (match?.[1]) return match[1];
    }
    if (finding.type === 'domain_site_profile' || finding.type === 'ip_profile_intel') return scanInputValue;
    if (finding.type === 'email_gravatar_public' && scanInputType === 'email') return scanInputValue;
    return finding.url || finding.value || scanInputValue;
  }

  return (
    <div className="space-y-5">
      <div className="space-y-1">
        <h3 className="text-base font-bold text-slate-900">
          What&apos;s out there ({cards.length})
        </h3>
        <p className="text-sm text-slate-600">
          Click any card below to inspect public profile details, linked emails, or saved pages.
        </p>
      </div>

      {cards.length === 0 ? (
        <div className="rounded-2xl border border-[var(--color-border)] bg-white p-8 text-center text-sm text-slate-600">
          No public photos, social accounts, or website previews were found. Check the All Clues tab for everything else.
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {cards.map((f) => {
            const isActive = selected?.id === f.id;
            const title = getDisplayTitle(f);
            const human = describeFindingForHumans(f);
            const bio =
              f.metadata?.bio ||
              f.metadata?.pageDescription ||
              (f.metadata?.displayName ? null : human.plainSummary) ||
              null;
            const hasStats = f.metadata?.stats && f.metadata.stats.length > 0;
            const isSite = f.type === 'domain_site_profile';

            return (
              <button
                key={f.id}
                type="button"
                aria-expanded={isActive}
                onClick={() => openCard(f)}
                className={`group text-left rounded-2xl border transition-all p-5 flex flex-col gap-3.5 cursor-pointer ${
                  isActive
                    ? 'border-indigo-600 bg-indigo-50/40 ring-2 ring-indigo-600/20'
                    : 'border-[var(--color-border)] bg-white hover:border-indigo-500/60 hover:bg-[#f5f6fb]/70'
                }`}
              >
                <div className="flex items-start gap-3.5">
                  <SafeImage
                    src={f.imageUrl}
                    alt={title}
                    fallback={getMonogram(f)}
                    className={`shrink-0 border border-[var(--color-border)] ${
                      isSite ? 'w-16 h-12 rounded-lg' : 'w-14 h-14 rounded-full'
                    }`}
                  />
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="text-xs font-semibold text-indigo-700 truncate">
                      {human.category}
                      {f.platform ? ` · ${f.platform}` : ''}
                    </div>
                    <div className="text-base font-bold text-slate-900 truncate">{title}</div>
                    {(f.metadata?.location || f.metadata?.company) && (
                      <div className="flex items-center gap-1 text-xs text-slate-600 truncate">
                        <MapPin className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                        <span className="truncate">
                          {[f.metadata?.company, f.metadata?.location].filter(Boolean).join(' · ')}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                {bio && (
                  <p className="text-sm text-slate-600 leading-relaxed line-clamp-2">{bio}</p>
                )}

                <div className="mt-auto pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-3 text-slate-600 tabular-nums">
                    {hasStats ? (
                      f.metadata!.stats!.slice(0, 2).map((s) => (
                        <span key={s.label}>
                          <strong className="font-semibold text-slate-900">{s.value}</strong> {s.label.toLowerCase()}
                        </span>
                      ))
                    ) : f.metadata?.links && f.metadata.links.length > 0 ? (
                      <span>
                        {f.metadata.links.length} public link{f.metadata.links.length === 1 ? '' : 's'}
                      </span>
                    ) : (
                      <span className={human.urgencyTone === 'danger' ? 'font-semibold text-rose-700' : 'text-slate-600'}>
                        {human.urgencyLabel}
                      </span>
                    )}
                  </div>
                  <span className="inline-flex items-center gap-1 font-semibold text-indigo-700 group-hover:text-indigo-800">
                    Peek inside
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {selected && (
        <section
          ref={inspectorRef}
          aria-label="Item details panel"
          className="rounded-2xl border border-indigo-600/40 bg-white p-6 space-y-5 scroll-mt-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--color-border)] pb-4">
            <div className="flex items-start gap-4 min-w-0">
              <SafeImage
                src={inspectData?.imageUrl ?? selected.imageUrl}
                alt={inspectData?.title ?? getDisplayTitle(selected)}
                fallback={getMonogram(selected)}
                className={`shrink-0 border border-[var(--color-border)] ${
                  selected.type === 'domain_site_profile' ? 'w-24 h-16 rounded-xl' : 'w-20 h-20 rounded-full'
                }`}
              />
              <div className="min-w-0 space-y-1">
                <div className="text-xs font-semibold text-indigo-700">
                  {describeFindingForHumans(selected).category}
                  {inspectData?.subtitle ? ` · ${inspectData.subtitle}` : selected.platform ? ` · ${selected.platform}` : ''}
                </div>
                <h4 className="text-lg font-bold text-slate-900 wrap-anywhere">
                  {inspectData?.title ?? getDisplayTitle(selected)}
                </h4>
                {(inspectData?.url ?? selected.url) && (
                  <a
                    href={inspectData?.url ?? selected.url ?? '#'}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-mono text-indigo-700 hover:text-indigo-800 underline underline-offset-2 wrap-anywhere"
                  >
                    <span>{inspectData?.url ?? selected.url}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                  </a>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onPivot(getAiTarget(selected), undefined, aiConfigured ? 'ai' : 'passive')}
                className="min-h-[40px] px-4 py-2 rounded-xl text-xs font-semibold bg-indigo-700 hover:bg-indigo-800 text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                {aiConfigured ? 'Ask AI Sidekick' : 'Look this up'}
              </button>
              <button
                type="button"
                aria-label="Close details panel"
                onClick={() => setSelected(null)}
                className="min-h-[40px] min-w-[40px] rounded-xl inline-flex items-center justify-center p-2 border border-[var(--color-border)] hover:border-slate-300 text-slate-600 hover:text-slate-900 cursor-pointer transition-colors"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          {inspecting && (
            <div className="flex items-center gap-2 text-sm text-slate-600 py-3">
              <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none text-indigo-700" aria-hidden="true" />
              Gathering public details for {getDisplayTitle(selected)}…
            </div>
          )}

          {inspectError && (
            <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
              {inspectError}
            </div>
          )}

          {!inspecting && inspectData && (
            <div className="space-y-5">
              <p className="text-sm text-slate-700 leading-relaxed">{inspectData.summary}</p>

              {inspectData.stats.length > 0 && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3">
                  {inspectData.stats.map((s) => (
                    <div key={s.label} className="rounded-xl bg-[#f5f6fb] border border-[var(--color-border)] px-3.5 py-2.5">
                      <div className="text-xs text-slate-600">{s.label}</div>
                      <div className="text-base font-bold text-slate-900 tabular-nums mt-0.5">
                        {s.value}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {inspectData.details.length > 0 && (
                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 text-sm border-t border-[var(--color-border)] pt-4">
                  {inspectData.details.map((d) => (
                    <div key={d.label} className="space-y-0.5 min-w-0">
                      <dt className="text-xs font-medium text-slate-500">{d.label}</dt>
                      <dd className="text-slate-900 wrap-anywhere">{d.value}</dd>
                    </div>
                  ))}
                </dl>
              )}

              {inspectData.emails.length > 0 && (
                <div className="space-y-2.5 border-t border-[var(--color-border)] pt-4">
                  <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                    <Mail className="h-4 w-4 text-indigo-700" aria-hidden="true" />
                    Public email addresses found ({inspectData.emails.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {inspectData.emails.map((em) => (
                      <div
                        key={em.email}
                        className="rounded-xl border border-[var(--color-border)] bg-[#f5f6fb] px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-mono text-slate-900 truncate">{em.email}</div>
                          {em.context && <div className="text-slate-600 truncate mt-0.5">{em.context}</div>}
                        </div>
                        <button
                          type="button"
                          onClick={() => onPivot(em.email, 'email', 'passive')}
                          className="min-h-[34px] px-2.5 rounded-lg bg-white border border-[var(--color-border)] hover:border-indigo-600 text-xs font-medium text-indigo-700 shrink-0 cursor-pointer transition-colors"
                        >
                          Check email
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.repos.length > 0 && (
                <div className="space-y-2.5 border-t border-[var(--color-border)] pt-4">
                  <div className="text-sm font-semibold text-slate-900">
                    Public code projects ({inspectData.repos.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {inspectData.repos.map((repo) => (
                      <div
                        key={repo.name}
                        className="rounded-xl border border-[var(--color-border)] bg-[#f5f6fb] p-3.5 space-y-1 text-xs"
                      >
                        <div className="flex items-baseline justify-between gap-2">
                          {repo.url ? (
                            <a
                              href={repo.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="font-medium text-indigo-700 hover:text-indigo-800 underline underline-offset-2 truncate"
                            >
                              {repo.name}
                            </a>
                          ) : (
                            <span className="font-medium text-slate-900 truncate">{repo.name}</span>
                          )}
                          <span className="text-slate-600 tabular-nums shrink-0">
                            {repo.language ? `${repo.language} · ` : ''}★ {repo.stars}
                          </span>
                        </div>
                        {repo.description && (
                          <p className="text-slate-600 line-clamp-2">{repo.description}</p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.highlights.length > 0 && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 border-t border-[var(--color-border)] pt-4">
                  {inspectData.highlights.map((group) => (
                    <div key={group.label} className="space-y-1.5">
                      <div className="text-xs font-semibold text-slate-900">{group.label}</div>
                      <ul className="rounded-xl border border-[var(--color-border)] bg-[#f5f6fb] divide-y divide-slate-200 max-h-44 overflow-y-auto text-xs font-mono">
                        {group.items.map((item) => (
                          <li key={item} className="px-3 py-2 text-slate-700 wrap-anywhere">
                            {item}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              )}

              {inspectData.links.length > 0 && (
                <div className="space-y-2 border-t border-[var(--color-border)] pt-4">
                  <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                    <Globe className="h-4 w-4 text-slate-500" aria-hidden="true" />
                    Connected links ({inspectData.links.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.links.map((l) => (
                      <a
                        key={`${l.label}-${l.url}`}
                        href={l.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="min-h-[36px] px-3 py-1.5 rounded-xl border border-[var(--color-border)] bg-[#f5f6fb] hover:border-indigo-600 text-xs font-medium text-slate-700 hover:text-indigo-800 inline-flex items-center gap-1.5 transition-colors"
                      >
                        <span>{l.label}</span>
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                      </a>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.pivots.length > 0 && (
                <div className="space-y-2 border-t border-[var(--color-border)] pt-4">
                  <div className="flex items-center gap-1.5 text-sm font-semibold text-slate-900">
                    <Search className="h-4 w-4 text-indigo-700" aria-hidden="true" />
                    Related clues you can check next
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.pivots.map((p) => (
                      <button
                        key={`${p.type}-${p.value}`}
                        type="button"
                        onClick={() => onPivot(p.value, p.type, 'passive')}
                        className="min-h-[36px] px-3 py-1.5 rounded-xl border border-[var(--color-border)] bg-white hover:border-indigo-600 hover:bg-indigo-50/40 text-xs text-slate-800 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
                      >
                        <span className="text-slate-500">{friendlyTargetTypeLabel(p.type)}:</span>
                        <span className="font-mono font-medium">{p.label}</span>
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
