import { useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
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
  if (f.type === 'breach_record_exposed') return f.platform ? `${f.platform} breach` : f.value;
  if (f.type === 'paste_leak_mention') return f.platform ? `${f.platform} paste` : f.value;
  if (f.type === 'ip_profile_intel') return `IP ${f.value}`;
  if (f.type === 'ip_open_ports') return 'Open ports (Shodan)';
  if (f.type === 'ip_known_cve') return 'CVE candidates (Shodan)';
  if (f.type === 'domain_favicon_hash') return 'Favicon fingerprint';
  if (f.type === 'tls_san_domains') return 'TLS SAN hostnames';
  return f.type;
}

function getMonogram(f: RankedScanFinding): string {
  if (f.type === 'wayback_leaked_file') return 'WB!';
  if (f.type === 'wayback_archived_page') return 'WB';
  if (f.type === 'ip_profile_intel' || f.type === 'ip_open_ports') return 'IP';
  if (f.type === 'ip_known_cve') return 'CVE';
  if (f.type === 'breach_record_exposed') return 'PWN';
  if (f.type === 'paste_leak_mention') return 'PST';
  if (f.type === 'domain_favicon_hash') return 'FAV';
  if (f.type === 'tls_san_domains') return 'SAN';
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
        className={`${className} flex items-center justify-center bg-slate-800 text-slate-300 font-mono text-sm font-semibold select-none`}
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
      className={`${className} object-cover bg-slate-900`}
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

  // Reset open drawer when switching scans.
  useEffect(() => {
    setSelected(null);
    setInspectData(null);
    setInspectError(null);
  }, [scanInputValue, scanInputType]);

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
      setInspectError(err instanceof Error ? err.message : 'Could not load deeper OSINT.');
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-medium text-slate-100">
            Visual profiles &amp; assets ({cards.length})
          </h3>
          <p className="text-xs text-slate-400">
            Click any image or profile card to pull targeted public OSINT, linked emails, repos, and pivots.
          </p>
        </div>
      </div>

      {cards.length === 0 ? (
        <div className="border border-slate-800 bg-slate-900/40 p-6 text-xs text-slate-400">
          No public avatars, site previews, or profile cards were returned on this pass. Check All findings or run AI Scan for deeper discovery.
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {cards.map((f) => {
            const isActive = selected?.id === f.id;
            const title = getDisplayTitle(f);
            const subtitle = f.platform || f.type;
            const bio =
              f.metadata?.bio ||
              f.metadata?.pageDescription ||
              (f.metadata?.displayName ? null : f.evidence) ||
              null;
            const hasStats = f.metadata?.stats && f.metadata.stats.length > 0;
            const isSite = f.type === 'domain_site_profile';

            return (
              <button
                key={f.id}
                type="button"
                onClick={() => openCard(f)}
                className={`group text-left border transition-colors p-4 flex flex-col gap-3 cursor-pointer ${
                  isActive
                    ? 'border-emerald-500 bg-slate-900'
                    : 'border-slate-800 bg-slate-900/50 hover:border-emerald-500/60 hover:bg-slate-900/80'
                }`}
              >
                <div className="flex items-start gap-3.5">
                  <SafeImage
                    src={f.imageUrl}
                    alt={title}
                    fallback={getMonogram(f)}
                    className={`shrink-0 border border-slate-700/80 ${
                      isSite ? 'w-16 h-12 rounded-sm' : 'w-14 h-14 rounded-full'
                    }`}
                  />
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] uppercase tracking-wider text-emerald-400 truncate">
                        {subtitle}
                      </span>
                      <ArrowUpRight className="h-3.5 w-3.5 text-slate-500 group-hover:text-emerald-400 shrink-0 transition-colors" />
                    </div>
                    <div className="text-sm font-medium text-slate-100 truncate">{title}</div>
                    {(f.metadata?.location || f.metadata?.company) && (
                      <div className="flex items-center gap-1 text-[11px] text-slate-400 truncate">
                        <MapPin className="h-3 w-3 shrink-0 text-slate-500" />
                        <span className="truncate">
                          {[f.metadata?.company, f.metadata?.location].filter(Boolean).join(' · ')}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                {bio && (
                  <p className="text-xs text-slate-400 leading-relaxed line-clamp-2">{bio}</p>
                )}

                <div className="mt-auto pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <div className="flex flex-wrap items-center gap-3 text-slate-300 tabular-nums">
                    {hasStats ? (
                      f.metadata!.stats!.slice(0, 2).map((s) => (
                        <span key={s.label}>
                          {s.value} <span className="text-slate-500">{s.label.toLowerCase()}</span>
                        </span>
                      ))
                    ) : f.metadata?.links && f.metadata.links.length > 0 ? (
                      <span className="text-slate-400">
                        {f.metadata.links.length} link{f.metadata.links.length === 1 ? '' : 's'}
                      </span>
                    ) : (
                      <span className="text-slate-500 truncate max-w-[160px]">
                        {f.imageUrl ? 'Image captured' : 'Public profile'}
                      </span>
                    )}
                  </div>
                  <span className="text-emerald-400 group-hover:text-emerald-300">Inspect</span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {selected && (
        <section
          ref={inspectorRef}
          aria-label="Entity drill-down inspector"
          className="border border-emerald-500/50 bg-slate-900/90 p-5 space-y-5 scroll-mt-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="flex items-start gap-4 min-w-0">
              <SafeImage
                src={inspectData?.imageUrl ?? selected.imageUrl}
                alt={inspectData?.title ?? getDisplayTitle(selected)}
                fallback={getMonogram(selected)}
                className={`shrink-0 border border-slate-700 ${
                  selected.type === 'domain_site_profile' ? 'w-24 h-16 rounded-sm' : 'w-20 h-20 rounded-full'
                }`}
              />
              <div className="min-w-0 space-y-1">
                <div className="font-mono text-[11px] uppercase tracking-wider text-emerald-400">
                  {inspectData?.subtitle ?? selected.platform ?? selected.type}
                </div>
                <h4 className="text-lg font-semibold text-slate-100 break-words">
                  {inspectData?.title ?? getDisplayTitle(selected)}
                </h4>
                {(inspectData?.url ?? selected.url) && (
                  <a
                    href={inspectData?.url ?? selected.url ?? '#'}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-mono text-emerald-400 hover:text-emerald-300 break-all"
                  >
                    <span>{inspectData?.url ?? selected.url}</span>
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onPivot(getAiTarget(selected), undefined, aiConfigured ? 'ai' : 'passive')}
                className="px-3 py-1.5 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {aiConfigured ? 'Deep dive (AI)' : 'Scan target'}
              </button>
              <button
                type="button"
                aria-label="Close inspector"
                onClick={() => setSelected(null)}
                className="p-1.5 border border-slate-700 hover:border-slate-500 text-slate-300 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {inspecting && (
            <div className="flex items-center gap-2 text-xs text-slate-300 py-3">
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              Pulling targeted public OSINT for {getDisplayTitle(selected)}…
            </div>
          )}

          {inspectError && (
            <div className="border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
              {inspectError}
            </div>
          )}

          {!inspecting && inspectData && (
            <div className="space-y-5">
              <p className="text-sm text-slate-300 leading-relaxed">{inspectData.summary}</p>

              {inspectData.stats.length > 0 && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3">
                  {inspectData.stats.map((s) => (
                    <div key={s.label} className="border border-slate-800 bg-[#0b0f17] px-3 py-2">
                      <div className="text-[11px] text-slate-500">{s.label}</div>
                      <div className="font-mono text-base font-semibold text-slate-100 tabular-nums">
                        {s.value}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {inspectData.details.length > 0 && (
                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-xs border-t border-slate-800 pt-4">
                  {inspectData.details.map((d) => (
                    <div key={d.label} className="space-y-0.5">
                      <dt className="text-slate-500 font-mono text-[11px]">{d.label}</dt>
                      <dd className="text-slate-200 break-words">{d.value}</dd>
                    </div>
                  ))}
                </dl>
              )}

              {inspectData.emails.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-4">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Mail className="h-3.5 w-3.5 text-emerald-400" />
                    Public emails discovered ({inspectData.emails.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {inspectData.emails.map((em) => (
                      <div
                        key={em.email}
                        className="border border-slate-800 bg-[#0b0f17] px-3 py-2 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-mono text-emerald-300 truncate">{em.email}</div>
                          {em.context && <div className="text-[11px] text-slate-500 truncate">{em.context}</div>}
                        </div>
                        <button
                          type="button"
                          onClick={() => onPivot(em.email, 'email', 'passive')}
                          className="text-[11px] font-medium text-slate-300 hover:text-emerald-400 shrink-0 cursor-pointer"
                        >
                          Pivot
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.repos.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-4">
                  <div className="text-xs font-medium text-slate-200">
                    Recent public repositories ({inspectData.repos.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {inspectData.repos.map((repo) => (
                      <div
                        key={repo.name}
                        className="border border-slate-800 bg-[#0b0f17] p-3 space-y-1 text-xs"
                      >
                        <div className="flex items-baseline justify-between gap-2">
                          {repo.url ? (
                            <a
                              href={repo.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="font-mono font-medium text-emerald-400 hover:text-emerald-300 truncate"
                            >
                              {repo.name}
                            </a>
                          ) : (
                            <span className="font-mono font-medium text-slate-100 truncate">{repo.name}</span>
                          )}
                          <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                            {repo.language ? `${repo.language} · ` : ''}★ {repo.stars}
                          </span>
                        </div>
                        {repo.description && (
                          <p className="text-[11px] text-slate-400 line-clamp-2">{repo.description}</p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.highlights.length > 0 && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 border-t border-slate-800 pt-4">
                  {inspectData.highlights.map((group) => (
                    <div key={group.label} className="space-y-1.5">
                      <div className="text-xs font-medium text-slate-200">{group.label}</div>
                      <ul className="border border-slate-800 bg-[#0b0f17] divide-y divide-slate-800/70 max-h-44 overflow-y-auto text-[11px] font-mono">
                        {group.items.map((item) => (
                          <li key={item} className="px-2.5 py-1.5 text-slate-300 break-all">
                            {item}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              )}

              {inspectData.links.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-4">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Globe className="h-3.5 w-3.5 text-slate-400" />
                    Cross-links found ({inspectData.links.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.links.map((l) => (
                      <a
                        key={`${l.label}-${l.url}`}
                        href={l.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-2.5 py-1 border border-slate-700 hover:border-emerald-500 text-xs font-mono text-slate-300 hover:text-emerald-300 inline-flex items-center gap-1"
                      >
                        <span>{l.label}</span>
                        <ExternalLink className="h-3 w-3 shrink-0" />
                      </a>
                    ))}
                  </div>
                </div>
              )}

              {inspectData.pivots.length > 0 && (
                <div className="space-y-2 border-t border-slate-800 pt-4">
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
                    <Search className="h-3.5 w-3.5 text-emerald-400" />
                    Pivot to related targets
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {inspectData.pivots.map((p) => (
                      <button
                        key={`${p.type}-${p.value}`}
                        type="button"
                        onClick={() => onPivot(p.value, p.type, 'passive')}
                        className="px-2.5 py-1.5 border border-slate-700 hover:border-emerald-500 bg-[#0b0f17] text-xs font-mono text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer"
                      >
                        <span className="text-slate-500">{p.type}:</span>
                        <span>{p.label}</span>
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
