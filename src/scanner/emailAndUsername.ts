import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import {
  analyzeDkimAndBimi,
  analyzeDnsSnapshot,
  analyzeDnssecAndWildcard,
  collectDkimAndBimiSnapshot,
  collectDnsSnapshot,
  collectDnssecAndWildcardSnapshot,
  runPassiveDomainAudit,
} from './passiveDomainAudit';
import type { ScanInputType } from '../shared/detect';
import { isPrivateIpLiteral } from '../shared/detect';
import { executeOsintTool } from './osintTools';
import { parsePhoneIntelligence } from './osintToolsAdvanced';
import type { FindingMetadata, InstantFindingCandidate } from './store';
import { discoverWaybackArchive, toWaybackFindingCandidates } from './waybackDiscovery';

const ROLE_ACCOUNT_LOCAL_PARTS = new Set([
  'admin',
  'administrator',
  'billing',
  'contact',
  'hello',
  'help',
  'hr',
  'info',
  'marketing',
  'noreply',
  'no-reply',
  'ops',
  'postmaster',
  'privacy',
  'sales',
  'security',
  'support',
  'team',
  'webmaster',
]);

const REQUEST_TIMEOUT_MS = 5000;
const MAX_REDIRECT_HOPS = 4;
const USER_AGENT = 'ExposureAuditLocal/1.0 (+public-passive-osint)';

export interface ExtractedProfileData {
  imageUrl?: string | null;
  metadata?: FindingMetadata | null;
  evidence?: string | null;
}

export interface PlatformProbe {
  platform: string;
  profileUrl: (handle: string) => string;
  probeUrl?: (handle: string) => string;
  method?: 'GET' | 'HEAD';
  accept?: string;
  /** Optional body check for JSON APIs that return HTTP 200 with null when missing. */
  isFound?: (status: number, bodyText: string) => boolean | 'unknown';
  /** Extract public avatar image & structured profile metadata directly from the first-scan response. */
  extractProfile?: (bodyText: string, handle: string) => ExtractedProfileData | null;
}

function isBlockedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (isPrivateIpLiteral(normalized)) return true;
  if (normalized.startsWith('::ffff:')) {
    return isPrivateIpLiteral(normalized.slice('::ffff:'.length));
  }
  if (normalized === '::' || normalized === '0.0.0.0') return true;
  if (net.isIPv4(normalized)) {
    const [a, b] = normalized.split('.').map((n) => Number.parseInt(n, 10));
    if (a >= 224) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
  }
  return false;
}

export function safePublicUrl(raw: unknown, baseUrl?: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = baseUrl ? new URL(trimmed, baseUrl) : new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname.toLowerCase();
    if (host === 'metadata.google.internal' || isPrivateIpLiteral(host)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function normalizeWebsiteUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) return safePublicUrl(trimmed);
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(trimmed)) return safePublicUrl(`https://${trimmed}`);
  return null;
}

function strOrNull(value: unknown, max = 320): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.replace(/\s+/g, ' ').trim();
  return trimmed ? trimmed.slice(0, max) : null;
}

function decodeBasicEntities(value: string): string {
  return value
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&nbsp;/gi, ' ');
}

function getMetaContent(html: string, attr: 'property' | 'name', key: string): string | null {
  const esc = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(
    `<meta[^>]+${attr}=["']${esc}["'][^>]+content=["']([^"']*)["'][^>]*>`,
    'i',
  );
  const re2 = new RegExp(
    `<meta[^>]+content=["']([^"']*)["'][^>]+${attr}=["']${esc}["'][^>]*>`,
    'i',
  );
  const match = html.match(re1) ?? html.match(re2);
  return match?.[1] ? decodeBasicEntities(match[1]).replace(/\s+/g, ' ').trim().slice(0, 400) : null;
}

function getLinkHref(html: string, relPattern: RegExp): string | null {
  const tags = html.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of tags) {
    const relMatch = tag.match(/rel=["']([^"']*)["']/i);
    if (!relMatch || !relPattern.test(relMatch[1])) continue;
    const hrefMatch = tag.match(/href=["']([^"']*)["']/i);
    if (hrefMatch?.[1]) return decodeBasicEntities(hrefMatch[1]).trim();
  }
  return null;
}

export interface SiteMediaMetadata {
  finalUrl: string;
  pageTitle: string | null;
  pageDescription: string | null;
  ogImageUrl: string | null;
  faviconUrl: string | null;
  links: Array<{ label: string; url: string }>;
}

export function extractHtmlMediaMeta(html: string, baseUrl: string): SiteMediaMetadata {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const pageTitle = titleMatch
    ? decodeBasicEntities(titleMatch[1]).replace(/\s+/g, ' ').trim().slice(0, 200) || null
    : null;
  const pageDescription =
    getMetaContent(html, 'name', 'description') ?? getMetaContent(html, 'property', 'og:description');
  const rawOgImage =
    getMetaContent(html, 'property', 'og:image') ??
    getMetaContent(html, 'property', 'og:image:secure_url') ??
    getMetaContent(html, 'name', 'twitter:image') ??
    getMetaContent(html, 'name', 'twitter:image:src');
  const ogImageUrl = rawOgImage ? safePublicUrl(rawOgImage, baseUrl) : null;

  const rawIcon =
    getLinkHref(html, /apple-touch-icon/i) ??
    getLinkHref(html, /\bicon\b/i) ??
    '/favicon.ico';
  const faviconUrl = safePublicUrl(rawIcon, baseUrl);

  const links: Array<{ label: string; url: string }> = [];
  const seen = new Set<string>();
  const anchorRe = /<a\b[^>]+href=["']([^"']+)["'][^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = anchorRe.exec(html)) !== null && links.length < 12) {
    const href = decodeBasicEntities(match[1]).trim();
    if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('javascript:')) continue;
    const resolved = safePublicUrl(href, baseUrl);
    if (!resolved || seen.has(resolved)) continue;
    try {
      const baseHost = new URL(baseUrl).hostname.toLowerCase();
      const targetUrl = new URL(resolved);
      if (targetUrl.hostname.toLowerCase() !== baseHost) {
        seen.add(resolved);
        links.push({ label: targetUrl.hostname, url: resolved });
      }
    } catch {
      // Ignore malformed URLs.
    }
  }

  return { finalUrl: baseUrl, pageTitle, pageDescription, ogImageUrl, faviconUrl, links };
}

function buildEvidenceLine(meta: FindingMetadata | null | undefined): string | null {
  if (!meta) return null;
  const parts: string[] = [];
  if (meta.displayName) parts.push(meta.displayName);
  if (meta.company) parts.push(meta.company);
  if (meta.location) parts.push(meta.location);
  if (meta.stats && meta.stats.length > 0) {
    parts.push(meta.stats.slice(0, 3).map((s) => `${s.value} ${s.label.toLowerCase()}`).join(' · '));
  }
  if (parts.length === 0 && meta.bio) return meta.bio.slice(0, 220);
  return parts.length > 0 ? parts.join(' · ').slice(0, 240) : null;
}

export function extractGravatarProfile(bodyText: string): ExtractedProfileData | null {
  try {
    const parsed = JSON.parse(bodyText) as {
      entry?: Array<{
        displayName?: string;
        preferredUsername?: string;
        aboutMe?: string;
        currentLocation?: string;
        thumbnailUrl?: string;
        profileUrl?: string;
        urls?: Array<{ title?: string; value?: string }>;
        accounts?: Array<{ shortname?: string; display?: string; url?: string }>;
        emails?: Array<{ value?: string }>;
      }>;
    };
    const entry = parsed.entry?.[0];
    if (!entry) return null;
    const rawThumb = entry.thumbnailUrl ? `${entry.thumbnailUrl}${entry.thumbnailUrl.includes('?') ? '&' : '?'}s=256` : null;
    const imageUrl = safePublicUrl(rawThumb);
    const links: Array<{ label: string; url: string }> = [];
    for (const acc of entry.accounts ?? []) {
      const safe = safePublicUrl(acc.url);
      if (safe) links.push({ label: acc.shortname || acc.display || 'Account', url: safe });
    }
    for (const u of entry.urls ?? []) {
      const safe = safePublicUrl(u.value);
      if (safe) links.push({ label: u.title || 'Link', url: safe });
    }
    const emails = (entry.emails ?? [])
      .map((e) => strOrNull(e.value, 160))
      .filter((v): v is string => Boolean(v));
    const metadata: FindingMetadata = {
      displayName: strOrNull(entry.displayName ?? entry.preferredUsername, 120),
      bio: strOrNull(entry.aboutMe, 320),
      location: strOrNull(entry.currentLocation, 120),
      website: links[0]?.url ?? safePublicUrl(entry.profileUrl),
      links: links.slice(0, 12),
      emails: emails.slice(0, 8),
    };
    return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
  } catch {
    return null;
  }
}

export function extractPlatformProfile(
  platform: string,
  bodyText: string,
  _handle: string,
): ExtractedProfileData | null {
  try {
    switch (platform) {
      case 'github': {
        const u = JSON.parse(bodyText) as Record<string, unknown>;
        if (!u || typeof u.login !== 'string') return null;
        const imageUrl = safePublicUrl(u.avatar_url);
        const website = normalizeWebsiteUrl(u.blog);
        const links: Array<{ label: string; url: string }> = [];
        if (website) links.push({ label: 'Website', url: website });
        const tw = strOrNull(u.twitter_username, 80);
        if (tw) links.push({ label: `X (@${tw})`, url: `https://x.com/${encodeURIComponent(tw)}` });
        const emails = strOrNull(u.email, 160) ? [String(u.email).trim()] : [];
        const metadata: FindingMetadata = {
          displayName: strOrNull(u.name ?? u.login, 120),
          bio: strOrNull(u.bio, 320),
          company: strOrNull(u.company, 120),
          location: strOrNull(u.location, 120),
          website,
          joinedAt: strOrNull(u.created_at, 40),
          stats: [
            { label: 'Repos', value: Number(u.public_repos ?? 0) },
            { label: 'Followers', value: Number(u.followers ?? 0) },
            { label: 'Following', value: Number(u.following ?? 0) },
          ],
          links,
          emails,
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'gitlab': {
        const rows = JSON.parse(bodyText) as Array<Record<string, unknown>>;
        const u = Array.isArray(rows) ? rows[0] : null;
        if (!u) return null;
        const imageUrl = safePublicUrl(u.avatar_url);
        const metadata: FindingMetadata = {
          displayName: strOrNull(u.name ?? u.username, 120),
          bio: strOrNull(u.state ? `Account state: ${String(u.state)}` : null, 120),
          links: [],
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'devto': {
        const u = JSON.parse(bodyText) as Record<string, unknown>;
        if (!u || typeof u.username !== 'string') return null;
        const imageUrl = safePublicUrl(u.profile_image);
        const website = normalizeWebsiteUrl(u.website_url);
        const links: Array<{ label: string; url: string }> = [];
        if (website) links.push({ label: 'Website', url: website });
        const gh = strOrNull(u.github_username, 80);
        if (gh) links.push({ label: `GitHub (@${gh})`, url: `https://github.com/${encodeURIComponent(gh)}` });
        const tw = strOrNull(u.twitter_username, 80);
        if (tw) links.push({ label: `X (@${tw})`, url: `https://x.com/${encodeURIComponent(tw)}` });
        const metadata: FindingMetadata = {
          displayName: strOrNull(u.name ?? u.username, 120),
          bio: strOrNull(u.summary, 320),
          location: strOrNull(u.location, 120),
          website,
          joinedAt: strOrNull(u.joined_at, 60),
          links,
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'keybase': {
        const parsed = JSON.parse(bodyText) as {
          them?: Array<{
            basics?: { username?: string };
            profile?: { full_name?: string; bio?: string; location?: string };
            pictures?: { primary?: { url?: string } };
          } | null>;
        };
        const them = parsed.them?.find((item) => item !== null);
        if (!them) return null;
        const imageUrl = safePublicUrl(them.pictures?.primary?.url);
        const metadata: FindingMetadata = {
          displayName: strOrNull(them.profile?.full_name ?? them.basics?.username, 120),
          bio: strOrNull(them.profile?.bio, 320),
          location: strOrNull(them.profile?.location, 120),
          links: [],
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'gravatar':
        return extractGravatarProfile(bodyText);

      case 'hackernews': {
        const u = JSON.parse(bodyText) as { id?: string; about?: string; karma?: number; created?: number } | null;
        if (!u || !u.id) return null;
        const joinedAt =
          typeof u.created === 'number' && u.created > 0
            ? new Date(u.created * 1000).toISOString().slice(0, 10)
            : null;
        const cleanAbout = u.about
          ? decodeBasicEntities(u.about.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 320)
          : null;
        const metadata: FindingMetadata = {
          displayName: strOrNull(u.id, 120),
          bio: cleanAbout,
          joinedAt,
          stats: [{ label: 'Karma', value: Number(u.karma ?? 0) }],
        };
        return { imageUrl: null, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'dockerhub': {
        const u = JSON.parse(bodyText) as Record<string, unknown>;
        if (!u) return null;
        const imageUrl = safePublicUrl(u.gravatar_url);
        const metadata: FindingMetadata = {
          displayName: strOrNull(u.full_name ?? u.username, 120),
          company: strOrNull(u.company, 120),
          location: strOrNull(u.location, 120),
          joinedAt: strOrNull(u.date_joined, 40),
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      case 'reddit': {
        const parsed = JSON.parse(bodyText) as {
          data?: {
            name?: string;
            icon_img?: string;
            total_karma?: number;
            created_utc?: number;
            subreddit?: { title?: string; public_description?: string };
          };
        };
        const d = parsed.data;
        if (!d) return null;
        const rawIcon = typeof d.icon_img === 'string' ? d.icon_img.split('?')[0] : null;
        const imageUrl = safePublicUrl(rawIcon);
        const joinedAt =
          typeof d.created_utc === 'number' && d.created_utc > 0
            ? new Date(d.created_utc * 1000).toISOString().slice(0, 10)
            : null;
        const metadata: FindingMetadata = {
          displayName: strOrNull(d.subreddit?.title ?? d.name, 120),
          bio: strOrNull(d.subreddit?.public_description, 320),
          joinedAt,
          stats: [{ label: 'Karma', value: Number(d.total_karma ?? 0) }],
        };
        return { imageUrl, metadata, evidence: buildEvidenceLine(metadata) };
      }

      default:
        return null;
    }
  } catch {
    return null;
  }
}

export const USERNAME_PLATFORMS: readonly PlatformProbe[] = [
  {
    platform: 'github',
    profileUrl: (h) => `https://github.com/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://api.github.com/users/${encodeURIComponent(h)}`,
    method: 'GET',
    accept: 'application/vnd.github+json',
    isFound: (status) => {
      if (status === 200) return true;
      if (status === 404) return false;
      return 'unknown';
    },
    extractProfile: (body, handle) => extractPlatformProfile('github', body, handle),
  },
  {
    platform: 'gitlab',
    profileUrl: (h) => `https://gitlab.com/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://gitlab.com/api/v4/users?username=${encodeURIComponent(h)}`,
    method: 'GET',
    isFound: (status, body) => {
      if (status !== 200) return status === 404 ? false : 'unknown';
      try {
        const parsed = JSON.parse(body);
        return Array.isArray(parsed) && parsed.length > 0;
      } catch {
        return 'unknown';
      }
    },
    extractProfile: (body, handle) => extractPlatformProfile('gitlab', body, handle),
  },
  {
    platform: 'npm',
    profileUrl: (h) => `https://www.npmjs.com/~${encodeURIComponent(h)}`,
    method: 'HEAD',
  },
  {
    platform: 'pypi',
    profileUrl: (h) => `https://pypi.org/user/${encodeURIComponent(h)}/`,
    method: 'HEAD',
  },
  {
    platform: 'hackernews',
    profileUrl: (h) => `https://news.ycombinator.com/user?id=${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(h)}.json`,
    method: 'GET',
    isFound: (status, body) => {
      if (status !== 200) return 'unknown';
      return body.trim() !== 'null' && body.trim().length > 2;
    },
    extractProfile: (body, handle) => extractPlatformProfile('hackernews', body, handle),
  },
  {
    platform: 'devto',
    profileUrl: (h) => `https://dev.to/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://dev.to/api/users/by_username?url=${encodeURIComponent(h)}`,
    method: 'GET',
    isFound: (status) => {
      if (status === 200) return true;
      if (status === 404) return false;
      return 'unknown';
    },
    extractProfile: (body, handle) => extractPlatformProfile('devto', body, handle),
  },
  {
    platform: 'keybase',
    profileUrl: (h) => `https://keybase.io/${encodeURIComponent(h)}`,
    probeUrl: (h) =>
      `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${encodeURIComponent(h)}&fields=basics,profile,pictures`,
    method: 'GET',
    isFound: (status, body) => {
      if (status !== 200) return 'unknown';
      try {
        const parsed = JSON.parse(body) as { status?: { code?: number }; them?: Array<unknown> };
        if (parsed.status?.code !== 0) return 'unknown';
        return Array.isArray(parsed.them) && parsed.them.some((item) => item !== null);
      } catch {
        return 'unknown';
      }
    },
    extractProfile: (body, handle) => extractPlatformProfile('keybase', body, handle),
  },
  {
    platform: 'dockerhub',
    profileUrl: (h) => `https://hub.docker.com/u/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://hub.docker.com/v2/users/${encodeURIComponent(h)}/`,
    method: 'GET',
    extractProfile: (body, handle) => extractPlatformProfile('dockerhub', body, handle),
  },
  {
    platform: 'gravatar',
    profileUrl: (h) => `https://en.gravatar.com/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://en.gravatar.com/${encodeURIComponent(h)}.json`,
    method: 'GET',
    extractProfile: (body, handle) => extractPlatformProfile('gravatar', body, handle),
  },
  {
    platform: 'codepen',
    profileUrl: (h) => `https://codepen.io/${encodeURIComponent(h)}`,
    method: 'HEAD',
  },
  {
    platform: 'replit',
    profileUrl: (h) => `https://replit.com/@${encodeURIComponent(h)}`,
    method: 'HEAD',
  },
  {
    platform: 'reddit',
    profileUrl: (h) => `https://www.reddit.com/user/${encodeURIComponent(h)}`,
    probeUrl: (h) => `https://www.reddit.com/user/${encodeURIComponent(h)}/about.json`,
    method: 'GET',
    extractProfile: (body, handle) => extractPlatformProfile('reddit', body, handle),
  },
];

async function assertPublicHost(hostname: string): Promise<void> {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (lower === 'metadata.google.internal' || isPrivateIpLiteral(lower)) {
    throw new Error(`Blocked host: ${hostname}`);
  }
  if (net.isIP(lower) !== 0) {
    if (isBlockedIp(lower)) throw new Error(`Blocked IP: ${lower}`);
    return;
  }
  const records = await dns.lookup(lower, { all: true, verbatim: true });
  if (records.length === 0) throw new Error(`Host lookup failed: ${hostname}`);
  for (const r of records) {
    if (isBlockedIp(r.address)) {
      throw new Error(`Blocked private/reserved address for ${hostname}`);
    }
  }
}

export async function fetchWithTimeout(
  url: string,
  method: 'GET' | 'HEAD',
  options: { accept?: string; timeoutMs?: number; maxBytes?: number; fetchImpl?: typeof fetch } = {},
): Promise<{ status: number; body: string; contentType: string; finalUrl: string }> {
  const doFetch = options.fetchImpl ?? fetch;
  const maxBytes = options.maxBytes ?? 131_072;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? REQUEST_TIMEOUT_MS);
  try {
    let currentUrl = url;
    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop += 1) {
      const safe = safePublicUrl(currentUrl);
      if (!safe) throw new Error('Blocked or invalid URL.');
      const parsed = new URL(safe);
      if (!options.fetchImpl) {
        await assertPublicHost(parsed.hostname);
      }
      const res = await doFetch(safe, {
        method,
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: options.accept ?? 'application/json,text/html;q=0.8,*/*;q=0.5',
        },
      });
      const location = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && location) {
        if (hop === MAX_REDIRECT_HOPS) throw new Error('Too many redirects.');
        const nextUrl = safePublicUrl(location, safe);
        if (!nextUrl) throw new Error('Redirect target blocked.');
        currentUrl = nextUrl;
        continue;
      }
      const body = method === 'GET' ? (await res.text()).slice(0, maxBytes) : '';
      return {
        status: res.status,
        body,
        contentType: res.headers.get('content-type') ?? '',
        finalUrl: safe,
      };
    }
    throw new Error('Redirect limit reached.');
  } finally {
    clearTimeout(timer);
  }
}

export async function collectSiteProfileFinding(
  domain: string,
  fetchImpl?: typeof fetch,
): Promise<InstantFindingCandidate | null> {
  const urls = [`https://${domain}/`, `http://${domain}/`];
  for (const candidateUrl of urls) {
    try {
      const res = await fetchWithTimeout(candidateUrl, 'GET', {
        accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        timeoutMs: 4500,
        maxBytes: 131_072,
        fetchImpl,
      });
      if (res.status >= 200 && res.status < 400 && res.contentType.toLowerCase().includes('html')) {
        const meta = extractHtmlMediaMeta(res.body, res.finalUrl);
        const imageUrl = meta.ogImageUrl ?? meta.faviconUrl;
        if (!meta.pageTitle && !meta.pageDescription && !imageUrl) continue;
        return {
          type: 'domain_site_profile',
          value: meta.pageTitle || domain,
          source: 'scanner:site_meta',
          confidence: 'verified',
          severity: 'info',
          status: 'open',
          platform: 'website',
          url: res.finalUrl,
          imageUrl,
          evidence: meta.pageDescription ? meta.pageDescription.slice(0, 220) : `HTTP ${res.status} · ${res.finalUrl}`,
          metadata: {
            displayName: meta.pageTitle ?? domain,
            bio: meta.pageDescription,
            pageTitle: meta.pageTitle,
            pageDescription: meta.pageDescription,
            faviconUrl: meta.faviconUrl,
            website: res.finalUrl,
            links: meta.links,
          },
        };
      }
    } catch {
      // Try fallback scheme or silently omit site preview if unreachable.
    }
  }
  return null;
}

function extractBimiLogoUrl(record: string | null | undefined): string | null {
  if (!record) return null;
  const match = record.match(/\bl=([^;\s]+)/i);
  if (!match?.[1]) return null;
  return safePublicUrl(match[1]);
}

export async function runEmailExposureAudit(email: string): Promise<InstantFindingCandidate[]> {
  const normalized = email.trim().toLowerCase();
  const [localPart, domain] = normalized.split('@');
  const findings: InstantFindingCandidate[] = [];

  if (ROLE_ACCOUNT_LOCAL_PARTS.has(localPart)) {
    findings.push({
      type: 'email_role_address',
      value: `${localPart}@${domain} is a shared role-based address`,
      source: 'scanner:email_syntax',
      confidence: 'verified',
      severity: 'low',
      status: 'open',
      platform: null,
    });
  }

  // Real Gravatar public avatar + optional public JSON profile via SHA-256 hash.
  const emailHash = crypto.createHash('sha256').update(normalized).digest('hex');
  const gravatarAvatarUrl = `https://www.gravatar.com/avatar/${emailHash}?d=404&s=256`;
  const gravatarProfileUrl = `https://en.gravatar.com/${emailHash}.json`;
  const [avatarResult, profileResult, siteProfile] = await Promise.allSettled([
    fetchWithTimeout(gravatarAvatarUrl, 'HEAD'),
    fetchWithTimeout(gravatarProfileUrl, 'GET'),
    collectSiteProfileFinding(domain),
  ]);

  if (avatarResult.status === 'fulfilled') {
    const res = avatarResult.value;
    if (res.status === 200) {
      const profileData =
        profileResult.status === 'fulfilled' && profileResult.value.status === 200
          ? extractGravatarProfile(profileResult.value.body)
          : null;
      findings.push({
        type: 'email_gravatar_public',
        value: profileData?.metadata?.displayName
          ? `${profileData.metadata.displayName} (Gravatar)`
          : `Public Gravatar avatar linked to ${emailHash.slice(0, 12)}…`,
        source: 'scanner:gravatar',
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: 'gravatar',
        url: `https://en.gravatar.com/${emailHash}`,
        imageUrl: profileData?.imageUrl ?? gravatarAvatarUrl,
        metadata: profileData?.metadata ?? {
          displayName: localPart,
          bio: 'Public Gravatar avatar matched via SHA-256 email hash.',
        },
        evidence: profileData?.evidence ?? `SHA-256 hash prefix ${emailHash.slice(0, 12)}`,
      });
    } else if (res.status === 404) {
      findings.push({
        type: 'email_gravatar_none',
        value: 'No public Gravatar avatar found',
        source: 'scanner:gravatar',
        confidence: 'verified',
        severity: 'info',
        status: 'fixed',
        platform: 'gravatar',
      });
    } else {
      findings.push({
        type: 'email_gravatar_unknown',
        value: `Gravatar returned HTTP ${res.status}`,
        source: 'scanner:gravatar',
        confidence: 'unknown',
        severity: 'info',
        status: 'unknown',
        platform: 'gravatar',
      });
    }
  } else {
    findings.push({
      type: 'email_gravatar_unknown',
      value: 'Gravatar check timed out or network blocked',
      source: 'scanner:gravatar',
      confidence: 'unknown',
      severity: 'info',
      status: 'unknown',
      platform: 'gravatar',
    });
  }

  if (siteProfile.status === 'fulfilled' && siteProfile.value) {
    findings.push(siteProfile.value);
  }

  // Real mail-domain DNS OSINT (MX, SPF, DMARC, DKIM, BIMI + logo URL, DNSSEC).
  const dnsSnapshot = await collectDnsSnapshot(domain);
  const [dkimBimiSnapshot, dnssecSnapshot] = await Promise.all([
    collectDkimAndBimiSnapshot(domain, dnsSnapshot.mx.length > 0),
    collectDnssecAndWildcardSnapshot(domain),
  ]);
  const bimiLogoUrl = extractBimiLogoUrl(dkimBimiSnapshot.bimiRecord);

  for (const item of [
    ...analyzeDnsSnapshot(dnsSnapshot),
    ...analyzeDkimAndBimi(dkimBimiSnapshot),
    ...analyzeDnssecAndWildcard(dnssecSnapshot),
  ]) {
    if (
      item.type === 'dns_mx' ||
      item.type.startsWith('spf_') ||
      item.type.startsWith('dmarc_') ||
      item.type.startsWith('dkim_') ||
      item.type.startsWith('bimi_') ||
      item.type.startsWith('dnssec_')
    ) {
      if (item.type === 'bimi_present' && bimiLogoUrl) {
        findings.push({
          ...item,
          platform: 'bimi',
          url: bimiLogoUrl,
          imageUrl: bimiLogoUrl,
          metadata: { displayName: `${domain} BIMI Logo`, bio: 'Public brand logo advertised in DNS BIMI record.' },
        });
      } else {
        findings.push(item);
      }
    }
  }

  const breachRes = await executeOsintTool(
    'breach_and_paste_lookup',
    { target: normalized },
    { recordFinding: () => {} },
  ).catch(() => null);

  if (breachRes?.ok) {
    const breaches = (breachRes.data.breaches ?? []) as Array<{
      name: string;
      date: string | null;
      exposedData: string[];
      source: string;
    }>;
    const pasteHits = (breachRes.data.pasteHits ?? []) as Array<{
      title: string;
      url: string;
      site: string;
      snippet: string;
    }>;
    const breachStatus = String(breachRes.data.breachStatus ?? 'unknown');

    if (breaches.length > 0) {
      for (const b of breaches.slice(0, 12)) {
        findings.push({
          type: 'breach_record_exposed',
          value: `${b.name}${b.date ? ` (${b.date.slice(0, 10)})` : ''}`,
          source: `scanner:${b.source}`,
          confidence: 'medium',
          severity: 'high',
          status: 'open',
          platform: 'breach',
          evidence:
            b.exposedData.length > 0
              ? `Exposed data classes: ${b.exposedData.slice(0, 8).join(', ')}`
              : 'Matched in public breach metadata catalog.',
        });
      }
    } else if (breachStatus === 'none') {
      findings.push({
        type: 'email_breach_none',
        value: 'No public breaches matched in XposedOrNot / HIBP public metadata',
        source: 'scanner:breach_catalog',
        confidence: 'medium',
        severity: 'info',
        status: 'fixed',
        platform: 'breach',
      });
    } else {
      findings.push({
        type: 'email_breach_unknown',
        value: 'Public breach metadata lookup timed out or was rate-limited (unknown)',
        source: 'scanner:breach_catalog',
        confidence: 'unknown',
        severity: 'info',
        status: 'unknown',
        platform: 'breach',
      });
    }

    for (const hit of pasteHits.slice(0, 6)) {
      findings.push({
        type: 'paste_leak_mention',
        value: hit.url,
        source: 'scanner:paste_search',
        confidence: 'medium',
        severity: 'high',
        status: 'open',
        platform: hit.site,
        url: hit.url,
        evidence: `${hit.title}${hit.snippet ? ` — ${hit.snippet}` : ''}`.slice(0, 260),
      });
    }
  }

  return findings;
}

export async function runUsernameExposureAudit(username: string): Promise<InstantFindingCandidate[]> {
  const handle = username.trim().replace(/^@+/, '');

  const [results, waybackRes] = await Promise.all([
    Promise.all(
      USERNAME_PLATFORMS.map(async (probe): Promise<InstantFindingCandidate | null> => {
        const targetUrl = probe.probeUrl ? probe.probeUrl(handle) : probe.profileUrl(handle);
        const profileUrl = probe.profileUrl(handle);
        try {
          const { status, body } = await fetchWithTimeout(targetUrl, probe.method ?? 'GET', {
            accept: probe.accept,
          });
          const verdict = probe.isFound
            ? probe.isFound(status, body)
            : status === 200
              ? true
              : status === 404
                ? false
                : 'unknown';

          if (verdict === true) {
            const extracted = probe.extractProfile ? probe.extractProfile(body, handle) : null;
            return {
              type: 'username_profile_found',
              value: profileUrl,
              source: `scanner:username_${probe.platform}`,
              confidence: 'medium',
              severity: 'low',
              status: 'open',
              platform: probe.platform,
              url: profileUrl,
              imageUrl: extracted?.imageUrl ?? null,
              metadata: extracted?.metadata ?? null,
              evidence: extracted?.evidence ?? null,
            };
          }

          if (verdict === 'unknown') {
            return {
              type: 'username_check_unknown',
              value: `${probe.platform} returned HTTP ${status} (blocked or rate-limited — not marked absent)`,
              source: `scanner:username_${probe.platform}`,
              confidence: 'unknown',
              severity: 'info',
              status: 'unknown',
              platform: probe.platform,
            };
          }

          return null;
        } catch {
          return {
            type: 'username_check_unknown',
            value: `${probe.platform} timed out or could not be reached`,
            source: `scanner:username_${probe.platform}`,
            confidence: 'unknown',
            severity: 'info',
            status: 'unknown',
            platform: probe.platform,
          };
        }
      }),
    ),
    discoverWaybackArchive({ target: handle, type: 'username', limit: 80 }).catch(() => null),
  ]);

  const findings = results.filter((r): r is InstantFindingCandidate => r !== null);
  if (findings.length === 0) {
    findings.push({
      type: 'username_no_matches',
      value: `No public profiles matched "${handle}" across ${USERNAME_PLATFORMS.length} checked platforms`,
      source: 'scanner:username',
      confidence: 'medium',
      severity: 'info',
      status: 'fixed',
      platform: null,
    });
  }
  if (waybackRes) {
    findings.push(...toWaybackFindingCandidates(waybackRes));
  }
  return findings;
}

export async function runPhoneExposureAudit(phone: string): Promise<InstantFindingCandidate[]> {
  const intel = parsePhoneIntelligence(phone);
  if (!intel) {
    return [
      {
        type: 'phone_invalid',
        value: `Invalid phone number format: ${phone}`,
        source: 'scanner:phone',
        confidence: 'unknown',
        severity: 'info',
        status: 'unknown',
        platform: 'phone',
      },
    ];
  }

  const findings: InstantFindingCandidate[] = [
    {
      type: 'phone_region_intel',
      value: `${intel.normalized} · ${intel.countryName}`,
      source: 'scanner:phone_e164',
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: 'phone',
      evidence: `Timezone hint: ${intel.timezoneHint} · Variants: ${intel.searchVariants.join(', ')}`,
      metadata: {
        displayName: intel.normalized,
        location: intel.countryName,
        bio: `Timezone: ${intel.timezoneHint}. Public messaging pivots available below.`,
        links: intel.messagingLinks.map((m) => ({ label: m.platform, url: m.url })),
      },
    },
  ];

  const toolRes = await executeOsintTool(
    'phone_osint_lookup',
    { phone: intel.normalized },
    { recordFinding: () => {} },
  );

  const mentions = (toolRes.data.publicMentions ?? []) as Array<{
    title: string;
    url: string;
    domain: string;
    snippet: string;
  }>;

  if (mentions.length > 0) {
    for (const m of mentions.slice(0, 8)) {
      findings.push({
        type: 'phone_web_mention',
        value: m.url,
        source: 'scanner:phone_web_search',
        confidence: 'medium',
        severity: 'low',
        status: 'open',
        platform: m.domain,
        url: m.url,
        evidence: `${m.title}${m.snippet ? ` — ${m.snippet}` : ''}`.slice(0, 260),
        metadata: {
          displayName: m.title,
          bio: m.snippet,
          website: m.url,
        },
      });
    }
  } else if (toolRes.data.webSearchStatus === 'unknown') {
    findings.push({
      type: 'phone_search_unknown',
      value: 'Public web search was rate-limited or blocked — caller mentions unverified (unknown)',
      source: 'scanner:phone_web_search',
      confidence: 'unknown',
      severity: 'info',
      status: 'unknown',
      platform: 'search',
    });
  }

  findings.push({
    type: 'phone_caller_id_unverified',
    value: 'Private caller-ID (Truecaller/carrier HLR) requires private API credentials — not guessed',
    source: 'scanner:phone_policy',
    confidence: 'verified',
    severity: 'info',
    status: 'unknown',
    platform: 'phone',
  });

  return findings;
}

export async function runIpExposureAudit(ip: string): Promise<InstantFindingCandidate[]> {
  const res = await executeOsintTool('ip_osint_lookup', { ip }, { recordFinding: () => {} });
  if (!res.ok) {
    return [
      {
        type: 'ip_lookup_unknown',
        value: res.summary,
        source: 'scanner:ip_osint',
        confidence: 'unknown',
        severity: 'info',
        status: 'unknown',
        platform: 'ip',
      },
    ];
  }

  const rdap = (res.data.rdap ?? null) as {
    networkName?: string | null;
    country?: string | null;
    cidr?: string | null;
    organization?: string | null;
  } | null;
  const geo = (res.data.geo ?? null) as {
    country?: string | null;
    city?: string | null;
    asn?: string | number | null;
    isp?: string | null;
    org?: string | null;
  } | null;
  const shodan = (res.data.shodan ?? { status: 'unknown', ports: [], cpes: [], hostnames: [], tags: [], vulns: [] }) as {
    status: string;
    ports: number[];
    cpes: string[];
    hostnames: string[];
    tags: string[];
    vulns: string[];
  };
  const tlsCert = (res.data.tlsCert ?? null) as {
    subjectCn?: string | null;
    subjectOrg?: string | null;
    subjectAltNames?: string[];
  } | null;
  const linkedHostnames = (res.data.linkedHostnames ?? []) as string[];

  const findings: InstantFindingCandidate[] = [
    {
      type: 'ip_profile_intel',
      value: `${ip}${rdap?.organization || geo?.isp ? ` · ${rdap?.organization || geo?.isp}` : ''}`,
      source: 'scanner:ip_rdap_geo',
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: 'ip',
      url: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
      evidence: [
        rdap?.cidr ? `CIDR ${rdap.cidr}` : null,
        geo?.asn ? `AS${geo.asn}` : null,
        geo?.country ? `${geo.city ? `${geo.city}, ` : ''}${geo.country}` : rdap?.country ?? null,
      ]
        .filter(Boolean)
        .join(' · ') || null,
      metadata: {
        displayName: ip,
        company: rdap?.organization ?? (geo?.isp ? String(geo.isp) : null),
        location: [geo?.city, geo?.country ?? rdap?.country].filter(Boolean).join(', ') || null,
        bio: rdap?.networkName ? `Network: ${rdap.networkName}${rdap.cidr ? ` (${rdap.cidr})` : ''}` : null,
        stats: [
          { label: 'Ports', value: shodan.ports.length },
          { label: 'CVEs', value: shodan.vulns.length },
          { label: 'Hosts', value: linkedHostnames.length },
        ],
        links: linkedHostnames.slice(0, 10).map((host) => ({
          label: host,
          url: `https://${host}`,
        })),
      },
    },
  ];

  if (shodan.ports.length > 0) {
    findings.push({
      type: 'ip_open_ports',
      value: `${ip}: ports ${shodan.ports.join(', ')}`,
      source: 'scanner:shodan_internetdb',
      confidence: 'high',
      severity: shodan.ports.some((p) => [21, 22, 23, 3389, 5432, 6379, 27017].includes(p)) ? 'medium' : 'low',
      status: 'open',
      platform: 'shodan',
      url: `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
      evidence: shodan.cpes.length > 0 ? `CPEs: ${shodan.cpes.slice(0, 4).join(', ')}` : null,
    });
  } else if (shodan.status === 'unknown') {
    findings.push({
      type: 'ip_shodan_unknown',
      value: 'Shodan InternetDB query unavailable or rate-limited (unknown)',
      source: 'scanner:shodan_internetdb',
      confidence: 'unknown',
      severity: 'info',
      status: 'unknown',
      platform: 'shodan',
    });
  }

  for (const cve of shodan.vulns.slice(0, 12)) {
    findings.push({
      type: 'ip_known_cve',
      value: `${cve} on ${ip}`,
      source: 'scanner:shodan_internetdb',
      confidence: 'medium',
      severity: 'high',
      status: 'open',
      platform: 'shodan',
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
      evidence: shodan.cpes.slice(0, 3).join(', ') || 'Reported passively by Shodan InternetDB',
    });
  }

  if (tlsCert?.subjectAltNames && tlsCert.subjectAltNames.length > 0) {
    findings.push({
      type: 'tls_san_domains',
      value: `${tlsCert.subjectAltNames.slice(0, 8).join(', ')}${tlsCert.subjectAltNames.length > 8 ? ` (+${tlsCert.subjectAltNames.length - 8} more)` : ''}`,
      source: 'scanner:ip_tls',
      confidence: 'verified',
      severity: 'info',
      status: 'open',
      platform: 'tls',
      metadata: {
        displayName: `TLS SANs (${tlsCert.subjectAltNames.length})`,
        company: tlsCert.subjectOrg ?? undefined,
        links: tlsCert.subjectAltNames.slice(0, 10).map((d) => ({
          label: d.replace(/^\*\./, ''),
          url: `https://${d.replace(/^\*\./, '')}`,
        })),
      },
    });
  }

  return findings;
}

export async function runInstantAudit(
  type: ScanInputType,
  value: string,
): Promise<InstantFindingCandidate[]> {
  if (type === 'ip') {
    return runIpExposureAudit(value);
  }
  if (type === 'phone') {
    return runPhoneExposureAudit(value);
  }
  if (type === 'domain') {
    const [domainFindings, siteProfile, waybackRes, infraPivotRes, breachRes] = await Promise.all([
      runPassiveDomainAudit(value),
      collectSiteProfileFinding(value),
      discoverWaybackArchive({ target: value, type: 'domain', limit: 120 }).catch(() => null),
      executeOsintTool('favicon_and_ssl_pivot', { target: value }, { recordFinding: () => {} }).catch(() => null),
      executeOsintTool('breach_and_paste_lookup', { target: value }, { recordFinding: () => {} }).catch(() => null),
    ]);
    const mapped: InstantFindingCandidate[] = domainFindings.map((f) => {
      if (f.type === 'bimi_present') {
        const logoUrl = extractBimiLogoUrl(f.value);
        if (logoUrl) {
          return {
            ...f,
            platform: 'bimi',
            url: logoUrl,
            imageUrl: logoUrl,
            metadata: { displayName: `${value} BIMI Logo`, bio: 'Public brand logo advertised in DNS BIMI record.' },
          };
        }
      }
      return { ...f, url: null };
    });
    if (siteProfile) {
      mapped.unshift(siteProfile);
    }
    if (infraPivotRes?.ok) {
      const fav = infraPivotRes.data.favicon as {
        status?: string;
        shodanHash?: number | null;
        sha256?: string | null;
        shodanQueryUrl?: string | null;
        url?: string;
      } | undefined;
      const pivotDomains = (infraPivotRes.data.pivotDomains ?? []) as string[];
      if (fav?.status === 'ok' && fav.shodanHash !== null && fav.shodanHash !== undefined) {
        mapped.push({
          type: 'domain_favicon_hash',
          value: `http.favicon.hash:${fav.shodanHash}`,
          source: 'scanner:favicon_mmh3',
          confidence: 'verified',
          severity: 'info',
          status: 'open',
          platform: 'shodan',
          url: fav.shodanQueryUrl ?? null,
          imageUrl: fav.url ?? null,
          evidence: `SHA-256 ${String(fav.sha256 ?? '').slice(0, 20)}… · click to pivot on Shodan`,
          metadata: {
            displayName: `Favicon hash ${fav.shodanHash}`,
            links: fav.shodanQueryUrl ? [{ label: 'Shodan favicon search', url: fav.shodanQueryUrl }] : [],
          },
        });
      }
      if (pivotDomains.length > 0) {
        mapped.push({
          type: 'tls_san_domains',
          value: `${pivotDomains.slice(0, 8).join(', ')}${pivotDomains.length > 8 ? ` (+${pivotDomains.length - 8} more)` : ''}`,
          source: 'scanner:tls_san_crt',
          confidence: 'high',
          severity: 'info',
          status: 'open',
          platform: 'tls',
          metadata: {
            displayName: `Shared Cert / SAN Domains (${pivotDomains.length})`,
            links: pivotDomains.slice(0, 10).map((d) => ({ label: d, url: `https://${d}` })),
          },
        });
      }
    }
    if (breachRes?.ok) {
      const breaches = (breachRes.data.breaches ?? []) as Array<{ name: string; date: string | null; exposedData: string[] }>;
      const pasteHits = (breachRes.data.pasteHits ?? []) as Array<{ title: string; url: string; site: string; snippet: string }>;
      for (const b of breaches.slice(0, 8)) {
        mapped.push({
          type: 'breach_record_exposed',
          value: `${b.name}${b.date ? ` (${b.date.slice(0, 10)})` : ''}`,
          source: 'scanner:hibp_public_catalog',
          confidence: 'high',
          severity: 'high',
          status: 'open',
          platform: 'breach',
          evidence: b.exposedData.length > 0 ? `Exposed data classes: ${b.exposedData.slice(0, 8).join(', ')}` : null,
        });
      }
      for (const hit of pasteHits.slice(0, 5)) {
        mapped.push({
          type: 'paste_leak_mention',
          value: hit.url,
          source: 'scanner:paste_search',
          confidence: 'medium',
          severity: 'high',
          status: 'open',
          platform: hit.site,
          url: hit.url,
          evidence: `${hit.title}${hit.snippet ? ` — ${hit.snippet}` : ''}`.slice(0, 260),
        });
      }
    }
    if (waybackRes) {
      mapped.push(...toWaybackFindingCandidates(waybackRes));
    }
    return mapped;
  }
  if (type === 'email') {
    return runEmailExposureAudit(value);
  }
  return runUsernameExposureAudit(value);
}
