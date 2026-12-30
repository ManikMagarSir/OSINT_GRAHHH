import crypto from 'node:crypto';
import type { ScanInputType } from '../shared/detect';
import { isIpLiteral, tryDetectScanInput } from '../shared/detect';
import {
  extractGravatarProfile,
  extractHtmlMediaMeta,
  extractPlatformProfile,
  fetchWithTimeout,
  safePublicUrl,
  USERNAME_PLATFORMS,
} from './emailAndUsername';
import { executeOsintTool, sanitizeExternalUrl, validatePublicDomain } from './osintTools';

export interface OsintInspectRequest {
  platform?: string | null;
  inputType?: ScanInputType | null;
  value?: string | null;
  url?: string | null;
}

export interface OsintInspectPivot {
  label: string;
  value: string;
  type: ScanInputType;
}

export interface OsintInspectResult {
  ok: boolean;
  kind: 'github' | 'profile' | 'email' | 'domain' | 'phone' | 'ip' | 'wayback' | 'url';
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
  pivots: OsintInspectPivot[];
  error?: string;
}

function addPivot(
  pivots: OsintInspectPivot[],
  seen: Set<string>,
  rawValue: string | null | undefined,
  label?: string,
  forcedType?: ScanInputType,
): void {
  if (!rawValue) return;
  const detected = tryDetectScanInput(rawValue, forcedType);
  if (!detected) return;
  const key = `${detected.type}:${detected.value.toLowerCase()}`;
  if (seen.has(key)) return;
  seen.add(key);
  pivots.push({
    label: label ?? detected.value,
    value: detected.value,
    type: detected.type,
  });
}

function extractGithubHandle(req: OsintInspectRequest): string | null {
  const candidates = [req.url, req.value];
  for (const raw of candidates) {
    if (!raw) continue;
    const trimmed = raw.trim();
    const match = trimmed.match(/^https?:\/\/(?:www\.)?github\.com\/([a-zA-Z0-9._-]+)\/?$/i);
    if (match?.[1]) return match[1];
  }
  if ((req.platform ?? '').toLowerCase() === 'github' && req.value) {
    const clean = req.value.trim().replace(/^@+/, '');
    if (/^[a-zA-Z0-9._-]{1,64}$/.test(clean)) return clean;
  }
  return null;
}

function extractHandleFromProfileUrl(platform: string, rawUrl: string | null | undefined, fallbackValue: string | null | undefined): string | null {
  const lower = platform.toLowerCase();
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      const segs = parsed.pathname.split('/').filter(Boolean);
      if (lower === 'hackernews') {
        const id = parsed.searchParams.get('id');
        if (id) return id;
      }
      if (lower === 'dockerhub' && segs[0] === 'u' && segs[1]) return segs[1];
      if (lower === 'reddit' && segs[0] === 'user' && segs[1]) return segs[1];
      if (segs[0]) return segs[0].replace(/^[@~]/, '');
    } catch {
      // Fall through to fallback value.
    }
  }
  if (fallbackValue && /^[a-zA-Z0-9._-]{1,64}$/.test(fallbackValue.trim().replace(/^@+/, ''))) {
    return fallbackValue.trim().replace(/^@+/, '');
  }
  return null;
}

export async function inspectOsintEntity(
  req: OsintInspectRequest,
  fetchImpl?: typeof fetch,
): Promise<OsintInspectResult> {
  const platform = (req.platform ?? '').trim().toLowerCase();
  const rawUrl = typeof req.url === 'string' && req.url.trim() ? req.url.trim() : null;
  const rawValue = typeof req.value === 'string' && req.value.trim() ? req.value.trim() : null;

  // Reject unsafe URLs immediately (SSRF guard).
  if (rawUrl) {
    const safeUrl = sanitizeExternalUrl(rawUrl);
    if (!safeUrl) {
      return {
        ok: false,
        kind: 'url',
        title: 'Blocked URL',
        subtitle: null,
        imageUrl: null,
        url: null,
        summary: 'URL rejected because it is not a public http(s) address.',
        details: [],
        stats: [],
        links: [],
        emails: [],
        repos: [],
        highlights: [],
        pivots: [],
        error: 'URL rejected (must be a public http/https URL).',
      };
    }
  }

  const noopCtx = { recordFinding: () => {}, fetchImpl };
  const pivots: OsintInspectPivot[] = [];
  const seenPivots = new Set<string>();

  // 0a) Wayback Machine snapshot inspection (archived web pages & leaked files).
  const waybackMatch = rawUrl?.match(/^https?:\/\/web\.archive\.org\/web\/(\d{4,14})(?:[a-z_]*)\/(https?:\/\/.+)$/i);
  if (platform === 'wayback' || waybackMatch) {
    const timestamp = waybackMatch?.[1] ?? '';
    const originalUrl =
      sanitizeExternalUrl(waybackMatch?.[2]) ??
      (rawValue ? sanitizeExternalUrl(rawValue) : null) ??
      (rawUrl && !waybackMatch ? sanitizeExternalUrl(rawUrl) : null);

    if (!originalUrl) {
      return {
        ok: false,
        kind: 'wayback',
        title: 'Invalid Wayback target',
        subtitle: 'Wayback Machine',
        imageUrl: null,
        url: rawUrl,
        summary: 'Provide a valid public archived URL to inspect.',
        details: [],
        stats: [],
        links: [],
        emails: [],
        repos: [],
        highlights: [],
        pivots: [],
        error: 'Invalid Wayback URL.',
      };
    }

    const snap = await executeOsintTool(
      'wayback_page_snapshot',
      timestamp ? { url: originalUrl, timestamp } : { url: originalUrl },
      noopCtx,
    );

    const archiveUrl = sanitizeExternalUrl(snap.data.archiveUrl) ?? rawUrl ?? originalUrl;
    const emailsFound = ((snap.data.emails ?? []) as string[]).map((em) => ({
      email: em,
      context: 'Archived Wayback snapshot',
    }));
    const phonesFound = (snap.data.phones ?? []) as string[];
    const socials = (snap.data.socialProfiles ?? []) as Array<{ platform: string; url: string }>;
    const trackers = (snap.data.trackerIds ?? []) as string[];
    const externalDomains = (snap.data.externalDomains ?? []) as string[];

    for (const em of emailsFound) addPivot(pivots, seenPivots, em.email, em.email, 'email');
    for (const ph of phonesFound) addPivot(pivots, seenPivots, ph, ph, 'phone');
    try {
      const origHost = new URL(originalUrl).hostname;
      addPivot(pivots, seenPivots, origHost, origHost, 'domain');
    } catch {
      // Ignore invalid host.
    }
    for (const ext of externalDomains.slice(0, 6)) addPivot(pivots, seenPivots, ext, ext, 'domain');

    const details: Array<{ label: string; value: string }> = [
      { label: 'Original URL', value: originalUrl },
      { label: 'Snapshot timestamp', value: String(snap.data.timestamp ?? (timestamp || 'Latest')) },
    ];
    if (snap.data.title) details.push({ label: 'Archived title', value: String(snap.data.title) });
    if (snap.data.excerpt) {
      details.push({ label: 'Extracted excerpt', value: String(snap.data.excerpt).slice(0, 700) });
    }

    const highlights: Array<{ label: string; items: string[] }> = [];
    if (phonesFound.length > 0) highlights.push({ label: 'Archived Phone Numbers', items: phonesFound });
    if (trackers.length > 0) highlights.push({ label: 'Tracker / Verification IDs', items: trackers });
    if (externalDomains.length > 0) {
      highlights.push({ label: 'Referenced External Domains', items: externalDomains.slice(0, 15) });
    }

    return {
      ok: snap.ok,
      kind: 'wayback',
      title: String(snap.data.title || new URL(originalUrl).pathname || originalUrl),
      subtitle: `Wayback Snapshot · ${String(snap.data.timestamp ?? (timestamp || 'latest'))}`,
      imageUrl: null,
      url: archiveUrl,
      summary: snap.summary,
      details,
      stats: [
        { label: 'Emails', value: emailsFound.length },
        { label: 'Phones', value: phonesFound.length },
        { label: 'Socials', value: socials.length },
        { label: 'Ext domains', value: externalDomains.length },
      ],
      links: [
        { label: 'Open in Wayback Machine', url: archiveUrl },
        { label: 'Original URL', url: originalUrl },
        ...socials.map((s) => ({ label: s.platform, url: s.url })),
      ],
      emails: emailsFound,
      repos: [],
      highlights,
      pivots,
      error: snap.ok ? undefined : snap.summary,
    };
  }

  // 0) Phone entity deep dive — E.164 region + open-web search + messaging pivots.
  if (req.inputType === 'phone' && !rawUrl && rawValue) {
    const phoneRes = await executeOsintTool('phone_osint_lookup', { phone: rawValue }, noopCtx);
    const mentions = (phoneRes.data.publicMentions ?? []) as Array<{
      title: string;
      url: string;
      domain: string;
      snippet: string;
    }>;
    const messagingLinks = (phoneRes.data.messagingLinks ?? []) as Array<{ platform: string; url: string }>;
    const linkedEmails = (phoneRes.data.linkedEmails ?? []) as string[];
    const linkedDomains = (phoneRes.data.linkedDomains ?? []) as string[];
    for (const d of linkedDomains) addPivot(pivots, seenPivots, d, d, 'domain');
    for (const em of linkedEmails) addPivot(pivots, seenPivots, em, em, 'email');

    const callerReg = (phoneRes.data.callerRegistry ?? {}) as { status?: string; data?: { carrier?: string; line_type?: string } };
    const callerLabel =
      callerReg.status === 'ok' && callerReg.data?.carrier
        ? `${callerReg.data.carrier}${callerReg.data.line_type ? ` (${callerReg.data.line_type})` : ''}`
        : 'unknown (no private Truecaller/CNAM API configured — showing open-web mentions only)';

    return {
      ok: phoneRes.ok,
      kind: 'phone',
      title: String(phoneRes.data.normalized ?? rawValue),
      subtitle: `Phone · ${String(phoneRes.data.countryName ?? 'E.164')}`,
      imageUrl: null,
      url: null,
      summary: phoneRes.summary,
      details: [
        { label: 'Region', value: String(phoneRes.data.countryName ?? 'Unknown') },
        { label: 'Timezone hint', value: String(phoneRes.data.timezoneHint ?? 'Unknown') },
        { label: 'Caller ID (Truecaller / CNAM)', value: callerLabel },
        { label: 'Search variants', value: ((phoneRes.data.searchVariants ?? []) as string[]).join(', ') },
      ],
      stats: [
        { label: 'Web mentions', value: mentions.length },
        { label: 'Linked domains', value: linkedDomains.length },
        { label: 'Linked emails', value: linkedEmails.length },
      ],
      links: [
        ...messagingLinks.map((m) => ({ label: m.platform, url: m.url })),
        ...mentions.slice(0, 6).map((m) => ({ label: m.domain, url: m.url })),
      ],
      emails: linkedEmails.map((em) => ({ email: em, context: 'Public web mention' })),
      repos: [],
      highlights:
        mentions.length > 0
          ? [{ label: 'Public Web Mentions', items: mentions.map((m) => `${m.title} — ${m.url}`) }]
          : [],
      pivots,
    };
  }

  // 0b) Public IP deep dive — PTR + RDAP + Geo/ASN + Shodan InternetDB + port 443 TLS SANs.
  const maybeIp = rawValue && isIpLiteral(rawValue.trim()) ? tryDetectScanInput(rawValue.trim(), 'ip') : null;
  if (req.inputType === 'ip' && maybeIp) {
    const ipRes = await executeOsintTool('ip_osint_lookup', { ip: maybeIp.value }, noopCtx);
    const rdap = (ipRes.data.rdap ?? {}) as Record<string, unknown>;
    const geo = (ipRes.data.geo ?? {}) as Record<string, unknown>;
    const shodan = (ipRes.data.shodan ?? { ports: [], vulns: [], cpes: [] }) as {
      ports: number[];
      vulns: string[];
      cpes: string[];
    };
    const linkedHostnames = (ipRes.data.linkedHostnames ?? []) as string[];
    for (const h of linkedHostnames.slice(0, 10)) {
      addPivot(pivots, seenPivots, h.replace(/^\*\./, ''), h, 'domain');
    }
    const details: Array<{ label: string; value: string }> = [];
    if (rdap.networkName) details.push({ label: 'RDAP Network', value: String(rdap.networkName) });
    if (rdap.cidr) details.push({ label: 'CIDR Range', value: String(rdap.cidr) });
    if (rdap.organization) details.push({ label: 'Organization', value: String(rdap.organization) });
    if (geo.asn) details.push({ label: 'ASN', value: `AS${String(geo.asn)} (${String(geo.isp ?? '')})` });
    if (geo.country) details.push({ label: 'Location', value: [geo.city, geo.country].filter(Boolean).join(', ') });

    const highlights: Array<{ label: string; items: string[] }> = [];
    if (shodan.ports.length > 0) highlights.push({ label: 'Open Ports', items: shodan.ports.map(String) });
    if (shodan.vulns.length > 0) highlights.push({ label: 'Known CVEs', items: shodan.vulns });
    if (linkedHostnames.length > 0) highlights.push({ label: 'Linked Hostnames / SANs', items: linkedHostnames });

    return {
      ok: ipRes.ok,
      kind: 'ip',
      title: maybeIp.value,
      subtitle: `Public IP · ${String(rdap.organization ?? geo.isp ?? 'Network Host')}`,
      imageUrl: null,
      url: `https://www.shodan.io/host/${encodeURIComponent(maybeIp.value)}`,
      summary: ipRes.summary,
      details,
      stats: [
        { label: 'Ports', value: shodan.ports.length },
        { label: 'CVEs', value: shodan.vulns.length },
        { label: 'Hostnames', value: linkedHostnames.length },
      ],
      links: [
        { label: 'Shodan Host', url: `https://www.shodan.io/host/${encodeURIComponent(maybeIp.value)}` },
        ...linkedHostnames.slice(0, 6).map((h) => ({ label: h, url: `https://${h.replace(/^\*\./, '')}` })),
      ],
      emails: [],
      repos: [],
      highlights,
      pivots,
    };
  }

  // 1) GitHub deep dive — profile + repos + public commit author emails.
  const ghHandle = extractGithubHandle(req);
  if (ghHandle) {
    const gh = await executeOsintTool('github_osint_lookup', { username: ghHandle }, noopCtx);
    if (!gh.ok || gh.data.exists === false) {
      return {
        ok: false,
        kind: 'github',
        title: `@${ghHandle}`,
        subtitle: 'GitHub',
        imageUrl: null,
        url: `https://github.com/${encodeURIComponent(ghHandle)}`,
        summary: gh.summary,
        details: [],
        stats: [],
        links: [],
        emails: [],
        repos: [],
        highlights: [],
        pivots: [],
        error: gh.summary,
      };
    }

    const profile = (gh.data.profile ?? {}) as Record<string, unknown>;
    const reposRaw = (gh.data.repos ?? []) as Array<Record<string, unknown>>;
    const commitEmailsRaw = (gh.data.commitEmails ?? []) as Array<{ email: string; name?: string; repo?: string }>;

    // Fetch avatar explicitly only if not present in profile response.
    let avatarUrl: string | null = null;
    try {
      const pRes = await fetchWithTimeout(`https://api.github.com/users/${encodeURIComponent(ghHandle)}`, 'GET', {
        accept: 'application/vnd.github+json',
        fetchImpl,
      });
      if (pRes.status === 200) {
        const parsed = JSON.parse(pRes.body) as { avatar_url?: unknown };
        avatarUrl = safePublicUrl(parsed.avatar_url);
      }
    } catch {
      avatarUrl = null;
    }

    const details: Array<{ label: string; value: string }> = [];
    if (profile.bio) details.push({ label: 'Bio', value: String(profile.bio) });
    if (profile.company) details.push({ label: 'Company', value: String(profile.company) });
    if (profile.location) details.push({ label: 'Location', value: String(profile.location) });
    if (profile.createdAt) details.push({ label: 'Joined', value: String(profile.createdAt).slice(0, 10) });

    const links: Array<{ label: string; url: string }> = [];
    const blogRaw = typeof profile.blog === 'string' ? profile.blog.trim() : '';
    if (blogRaw) {
      const blogUrl = safePublicUrl(/^https?:\/\//i.test(blogRaw) ? blogRaw : `https://${blogRaw}`);
      if (blogUrl) {
        links.push({ label: 'Website', url: blogUrl });
        addPivot(pivots, seenPivots, blogUrl, new URL(blogUrl).hostname, 'domain');
      }
    }
    if (profile.twitterUsername) {
      const tw = String(profile.twitterUsername);
      links.push({ label: `X (@${tw})`, url: `https://x.com/${encodeURIComponent(tw)}` });
      addPivot(pivots, seenPivots, tw, `@${tw}`, 'username');
    }

    const emails: Array<{ email: string; context?: string }> = [];
    const seenEmails = new Set<string>();
    if (typeof profile.email === 'string' && profile.email.trim()) {
      const em = profile.email.trim().toLowerCase();
      seenEmails.add(em);
      emails.push({ email: em, context: 'Public profile' });
      addPivot(pivots, seenPivots, em, em, 'email');
    }
    for (const c of commitEmailsRaw) {
      const em = c.email.trim().toLowerCase();
      if (!seenEmails.has(em)) {
        seenEmails.add(em);
        emails.push({ email: em, context: c.repo ? `Commit in ${c.repo}` : 'Public commit' });
        addPivot(pivots, seenPivots, em, em, 'email');
      }
    }

    const repos = reposRaw.map((r) => ({
      name: String(r.name ?? ''),
      description: typeof r.description === 'string' ? r.description : null,
      language: typeof r.language === 'string' ? r.language : null,
      stars: Number(r.stars ?? 0),
      url: safePublicUrl(r.htmlUrl),
    }));

    return {
      ok: true,
      kind: 'github',
      title: String(profile.name || profile.login || ghHandle),
      subtitle: `GitHub · @${String(profile.login || ghHandle)}`,
      imageUrl: avatarUrl,
      url: safePublicUrl(profile.htmlUrl) ?? `https://github.com/${encodeURIComponent(ghHandle)}`,
      summary: gh.summary,
      details,
      stats: [
        { label: 'Repos', value: Number(profile.publicRepos ?? 0) },
        { label: 'Followers', value: Number(profile.followers ?? 0) },
        { label: 'Following', value: Number(profile.following ?? 0) },
        { label: 'Commit emails', value: emails.length },
      ],
      links,
      emails,
      repos,
      highlights: [],
      pivots,
    };
  }

  // 2) Email or Gravatar deep dive — public Gravatar profile JSON + mail-domain DNS.
  const maybeEmail = rawValue && rawValue.includes('@') ? tryDetectScanInput(rawValue, 'email') : null;
  if (maybeEmail || platform === 'gravatar') {
    const emailValue = maybeEmail?.value ?? null;
    const hash = emailValue
      ? crypto.createHash('sha256').update(emailValue).digest('hex')
      : (rawUrl?.match(/gravatar\.com\/(?:avatar\/)?([a-f0-9]{32,64})/i)?.[1] ?? null);

    let title = emailValue ?? rawValue ?? 'Gravatar profile';
    let imageUrl: string | null = hash ? `https://www.gravatar.com/avatar/${hash}?d=404&s=256` : null;
    const details: Array<{ label: string; value: string }> = [];
    const links: Array<{ label: string; url: string }> = [];
    const emails: Array<{ email: string; context?: string }> = [];
    const highlights: Array<{ label: string; items: string[] }> = [];

    if (hash) {
      try {
        const res = await fetchWithTimeout(`https://en.gravatar.com/${hash}.json`, 'GET', { fetchImpl });
        if (res.status === 200) {
          const extracted = extractGravatarProfile(res.body);
          if (extracted?.imageUrl) imageUrl = extracted.imageUrl;
          if (extracted?.metadata?.displayName) title = extracted.metadata.displayName;
          if (extracted?.metadata?.bio) details.push({ label: 'Bio', value: extracted.metadata.bio });
          if (extracted?.metadata?.location) details.push({ label: 'Location', value: extracted.metadata.location });
          for (const l of extracted?.metadata?.links ?? []) {
            links.push(l);
            addPivot(pivots, seenPivots, l.url, l.label);
          }
          for (const em of extracted?.metadata?.emails ?? []) {
            emails.push({ email: em, context: 'Gravatar profile' });
            addPivot(pivots, seenPivots, em, em, 'email');
          }
        }
      } catch {
        // Keep hash metadata even if Gravatar profile JSON is unavailable.
      }
    }

    if (emailValue) {
      const domain = emailValue.split('@')[1];
      addPivot(pivots, seenPivots, domain, domain, 'domain');
      const auth = await executeOsintTool('email_auth_audit', { target: domain }, noopCtx);
      if (auth.ok) {
        const mx = (auth.data.mx ?? []) as Array<{ exchange: string; priority: number }>;
        if (mx.length > 0) {
          highlights.push({ label: 'MX Records', items: mx.slice(0, 6).map((m) => `${m.exchange} (prio ${m.priority})`) });
        }
        const dkim = (auth.data.dkimSelectorsFound ?? []) as string[];
        if (dkim.length > 0) highlights.push({ label: 'DKIM Selectors', items: dkim });
        if (auth.data.dnssecStatus) details.push({ label: 'DNSSEC', value: String(auth.data.dnssecStatus) });
      }
    }

    return {
      ok: true,
      kind: 'email',
      title,
      subtitle: emailValue ? `Email · ${emailValue}` : 'Gravatar',
      imageUrl,
      url: hash ? `https://en.gravatar.com/${hash}` : rawUrl,
      summary: emailValue
        ? `Public Gravatar & mail-domain OSINT for ${emailValue}`
        : 'Public Gravatar profile details retrieved.',
      details,
      stats: [
        { label: 'Linked URLs', value: links.length },
        { label: 'Public emails', value: emails.length },
      ],
      links,
      emails,
      repos: [],
      highlights,
      pivots,
    };
  }

  // 3) Known username platform probe deep dive (devto, keybase, gitlab, hackernews, dockerhub, reddit).
  const matchedProbe = USERNAME_PLATFORMS.find((p) => p.platform === platform);
  if (matchedProbe && matchedProbe.probeUrl) {
    const handle = extractHandleFromProfileUrl(platform, rawUrl, rawValue);
    if (handle) {
      const targetUrl = matchedProbe.probeUrl(handle);
      const profileUrl = matchedProbe.profileUrl(handle);
      try {
        const res = await fetchWithTimeout(targetUrl, 'GET', { accept: matchedProbe.accept, fetchImpl });
        const extracted = res.status === 200 ? extractPlatformProfile(platform, res.body, handle) : null;
        if (!extracted) {
          return {
            ok: false,
            kind: 'profile',
            title: handle,
            subtitle: platform,
            imageUrl: null,
            url: profileUrl,
            summary: `${platform} returned HTTP ${res.status} (unavailable or rate-limited).`,
            details: [],
            stats: [],
            links: [],
            emails: [],
            repos: [],
            highlights: [],
            pivots: [],
            error: `${platform} returned HTTP ${res.status}.`,
          };
        }
        const meta = extracted.metadata ?? {};
        const details: Array<{ label: string; value: string }> = [];
        if (meta.bio) details.push({ label: 'Bio', value: meta.bio });
        if (meta.company) details.push({ label: 'Company', value: meta.company });
        if (meta.location) details.push({ label: 'Location', value: meta.location });
        if (meta.joinedAt) details.push({ label: 'Joined', value: meta.joinedAt });
        const links = meta.links ?? [];
        for (const l of links) {
          const detected = tryDetectScanInput(l.url);
          if (detected) addPivot(pivots, seenPivots, detected.value, l.label, detected.type);
        }
        return {
          ok: true,
          kind: 'profile',
          title: meta.displayName || handle,
          subtitle: `${platform} · @${handle}`,
          imageUrl: extracted.imageUrl ?? null,
          url: profileUrl,
          summary: extracted.evidence || `Public ${platform} profile retrieved.`,
          details,
          stats: meta.stats ?? [],
          links,
          emails: (meta.emails ?? []).map((em) => ({ email: em, context: platform })),
          repos: [],
          highlights: [],
          pivots,
        };
      } catch (err) {
        return {
          ok: false,
          kind: 'profile',
          title: handle,
          subtitle: platform,
          imageUrl: null,
          url: profileUrl,
          summary: `Failed to reach ${platform}.`,
          details: [],
          stats: [],
          links: [],
          emails: [],
          repos: [],
          highlights: [],
          pivots: [],
          error: err instanceof Error ? err.message : 'Request failed.',
        };
      }
    }
  }

  // 4) Domain / website / public URL deep dive — DNS + RDAP + crt.sh + Shodan + Wayback + site metadata.
  let domainToInspect: string | null = null;
  try {
    if (rawUrl) {
      domainToInspect = validatePublicDomain(new URL(rawUrl).hostname);
    } else if (rawValue) {
      domainToInspect = validatePublicDomain(rawValue);
    }
  } catch (err) {
    return {
      ok: false,
      kind: 'domain',
      title: rawValue ?? rawUrl ?? 'Invalid target',
      subtitle: null,
      imageUrl: null,
      url: null,
      summary: err instanceof Error ? err.message : 'Target rejected.',
      details: [],
      stats: [],
      links: [],
      emails: [],
      repos: [],
      highlights: [],
      pivots: [],
      error: err instanceof Error ? err.message : 'Invalid domain or URL.',
    };
  }

  if (!domainToInspect) {
    return {
      ok: false,
      kind: 'url',
      title: 'No entity specified',
      subtitle: null,
      imageUrl: null,
      url: null,
      summary: 'Provide a profile, domain, email, or public URL to inspect.',
      details: [],
      stats: [],
      links: [],
      emails: [],
      repos: [],
      highlights: [],
      pivots: [],
      error: 'Missing entity to inspect.',
    };
  }

  const targetPageUrl = rawUrl ? sanitizeExternalUrl(rawUrl) ?? `https://${domainToInspect}/` : `https://${domainToInspect}/`;
  const [dnsRes, rdapRes, crtRes, shodanRes, waybackRes, pageRes] = await Promise.allSettled([
    executeOsintTool('dns_lookup', { domain: domainToInspect }, noopCtx),
    executeOsintTool('rdap_lookup', { domain: domainToInspect }, noopCtx),
    executeOsintTool('subdomain_crt_lookup', { domain: domainToInspect }, noopCtx),
    executeOsintTool('shodan_internetdb_lookup', { target: domainToInspect }, noopCtx),
    executeOsintTool('wayback_archive_lookup', { domain: domainToInspect }, noopCtx),
    fetchWithTimeout(targetPageUrl, 'GET', {
      accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
      fetchImpl,
    }),
  ]);

  const details: Array<{ label: string; value: string }> = [];
  const highlights: Array<{ label: string; items: string[] }> = [];
  const links: Array<{ label: string; url: string }> = [];
  let title = domainToInspect;
  let imageUrl: string | null = null;
  let pageSummary = '';

  if (pageRes.status === 'fulfilled' && pageRes.value.status >= 200 && pageRes.value.status < 400) {
    if (pageRes.value.contentType.toLowerCase().includes('html')) {
      const meta = extractHtmlMediaMeta(pageRes.value.body, pageRes.value.finalUrl);
      if (meta.pageTitle) title = meta.pageTitle;
      if (meta.pageDescription) {
        details.push({ label: 'Description', value: meta.pageDescription });
        pageSummary = meta.pageDescription;
      }
      imageUrl = meta.ogImageUrl ?? meta.faviconUrl;
      for (const l of meta.links) {
        links.push(l);
        try {
          addPivot(pivots, seenPivots, new URL(l.url).hostname, l.label, 'domain');
        } catch {
          // Ignore invalid URL.
        }
      }
    }
  }

  let ipCount = 0;
  if (dnsRes.status === 'fulfilled' && dnsRes.value.ok) {
    const a = (dnsRes.value.data.a ?? []) as string[];
    const aaaa = (dnsRes.value.data.aaaa ?? []) as string[];
    const mx = (dnsRes.value.data.mx ?? []) as Array<{ exchange: string; priority: number }>;
    const ns = (dnsRes.value.data.ns ?? []) as string[];
    ipCount = a.length + aaaa.length;
    if (a.length > 0 || aaaa.length > 0) highlights.push({ label: 'Resolved IPs', items: [...a, ...aaaa].slice(0, 8) });
    if (ns.length > 0) highlights.push({ label: 'Nameservers', items: ns.slice(0, 6) });
    if (mx.length > 0) highlights.push({ label: 'MX Records', items: mx.slice(0, 6).map((m) => `${m.exchange} (prio ${m.priority})`) });
  }

  if (rdapRes.status === 'fulfilled' && rdapRes.value.ok) {
    if (rdapRes.value.data.registrar) {
      details.push({ label: 'Registrar', value: String(rdapRes.value.data.registrar) });
    }
    const events = (rdapRes.value.data.events ?? []) as Array<{ action: string; date: string }>;
    const reg = events.find((e) => e.action === 'registration');
    const exp = events.find((e) => e.action === 'expiration');
    if (reg?.date) details.push({ label: 'Registered', value: reg.date.slice(0, 10) });
    if (exp?.date) details.push({ label: 'Expires', value: exp.date.slice(0, 10) });
  }

  let subCount = 0;
  if (crtRes.status === 'fulfilled' && crtRes.value.ok) {
    const subs = (crtRes.value.data.subdomains ?? []) as string[];
    subCount = Number(crtRes.value.data.totalUnique ?? subs.length);
    if (subs.length > 0) {
      highlights.push({ label: `CT Subdomains (${subCount})`, items: subs.slice(0, 20) });
      for (const s of subs.slice(0, 5)) {
        if (s !== domainToInspect) addPivot(pivots, seenPivots, s, s, 'domain');
      }
    }
  }

  let openPorts = 0;
  let cveCount = 0;
  if (shodanRes.status === 'fulfilled' && shodanRes.value.ok) {
    const hosts = (shodanRes.value.data.hosts ?? []) as Array<{ ip: string; ports: number[]; vulns: string[]; hostnames: string[] }>;
    const portItems = hosts.flatMap((h) => h.ports.map((p) => `${h.ip}:${p}`));
    const vulns = Array.from(new Set(hosts.flatMap((h) => h.vulns)));
    openPorts = portItems.length;
    cveCount = vulns.length;
    if (portItems.length > 0) highlights.push({ label: 'Shodan Open Ports', items: portItems.slice(0, 20) });
    if (vulns.length > 0) highlights.push({ label: 'Shodan Known CVEs', items: vulns.slice(0, 15) });
  }

  let waybackSensitive = 0;
  if (waybackRes.status === 'fulfilled' && waybackRes.value.ok) {
    const hits = (waybackRes.value.data.sensitiveHits ?? []) as Array<{ url: string; timestamp: string }>;
    waybackSensitive = hits.length;
    if (hits.length > 0) {
      highlights.push({ label: 'Wayback Notable Paths', items: hits.slice(0, 12).map((h) => h.url) });
    }
  }

  return {
    ok: true,
    kind: 'domain',
    title,
    subtitle: `Domain · ${domainToInspect}`,
    imageUrl,
    url: targetPageUrl,
    summary: pageSummary || `Passive infrastructure OSINT for ${domainToInspect} (${subCount} CT subdomains, ${openPorts} Shodan ports, ${cveCount} CVEs).`,
    details,
    stats: [
      { label: 'IPs', value: ipCount },
      { label: 'Subdomains', value: subCount },
      { label: 'Open ports', value: openPorts },
      { label: 'CVEs', value: cveCount },
      { label: 'Archive hits', value: waybackSensitive },
    ],
    links,
    emails: [],
    repos: [],
    highlights,
    pivots,
  };
}
