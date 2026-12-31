import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { isIpLiteral, isPrivateIpLiteral, tryDetectScanInput } from '../shared/detect';
import {
  coercePublicUrl,
  isBlockedOrChallengeHtml,
  pickStringArg,
  safeJsonParse,
  type OsintToolContext,
  type OsintToolMetadata,
  type OsintToolResult,
} from './osintTools';
import type { AdvancedToolHelpers } from './osintToolsAdvanced';

const USER_AGENT = 'ExposureAuditLocal/1.0 (+passive-osint-tool)';

export const EXTENDED_OSINT_TOOLS_METADATA: readonly OsintToolMetadata[] = [
  {
    name: 'ip_osint_lookup',
    category: 'network',
    description:
      'Comprehensive public IPv4/IPv6 OSINT: reverse DNS PTR, RDAP IP/ASN allocation & abuse contact, geolocation/ISP, Shodan InternetDB open ports/CPEs/CVEs, and port 443 TLS SAN hostnames.',
    parameters: {
      type: 'object',
      properties: {
        ip: { type: 'string', description: 'Public IPv4 or IPv6 address, e.g. 8.8.8.8' },
      },
      required: ['ip'],
    },
  },
  {
    name: 'js_rendered_scrape',
    category: 'web',
    description:
      'Headless Chromium scraper (with SSRF request blocking) for JS-heavy SPAs. Renders client-side DOM, captures XHR/API routes, extracts __NEXT_DATA__/JSON-LD hydration state, emails, phones, and external links (falls back cleanly if Chromium is absent).',
    parameters: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public http:// or https:// URL to render and scrape' },
        waitMs: { type: 'number', description: 'Optional post-load hydration wait in ms (0-3000, default 900)' },
      },
      required: ['url'],
    },
  },
  {
    name: 'breach_and_paste_lookup',
    category: 'identity',
    description:
      'Passive public breach metadata and paste-site leak check (XposedOrNot email breach metadata, HIBP public domain breach catalog, and Pastebin/Gist/Rentry dork search). Never accesses or stores passwords.',
    parameters: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Public email, domain, username, or phone number' },
      },
      required: ['target'],
    },
  },
  {
    name: 'favicon_and_ssl_pivot',
    category: 'network',
    description:
      'Fetch /favicon.ico (computing Shodan MurmurHash3 http.favicon.hash + SHA-256) and inspect live TLS certificate SHA-256, Organization, and Subject Alternative Names (SANs) to pivot to co-owned infrastructure.',
    parameters: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Public domain name or https:// URL to fingerprint' },
      },
      required: ['target'],
    },
  },
];

/**
 * Exact 32-bit MurmurHash3 (x86) matching Shodan's `http.favicon.hash` (signed 32-bit int
 * computed over RFC 2045 base64-encoded favicon bytes wrapped at 76 columns + trailing newline).
 */
export function murmurHash3x86_32(input: Buffer | string, seed = 0): number {
  const data = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  const len = data.length;
  const nblocks = Math.floor(len / 4);
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;

  for (let i = 0; i < nblocks; i += 1) {
    const offset = i * 4;
    let k1 =
      (data[offset] & 0xff) |
      ((data[offset + 1] & 0xff) << 8) |
      ((data[offset + 2] & 0xff) << 16) |
      ((data[offset + 3] & 0xff) << 24);
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }

  let k1 = 0;
  const tail = nblocks * 4;
  switch (len & 3) {
    case 3:
      k1 ^= (data[tail + 2] & 0xff) << 16;
    // falls through
    case 2:
      k1 ^= (data[tail + 1] & 0xff) << 8;
    // falls through
    case 1:
      k1 ^= data[tail] & 0xff;
      k1 = Math.imul(k1, c1);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, c2);
      h1 ^= k1;
      break;
    default:
      break;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  // Return signed 32-bit integer (same signed range as Shodan mmh3.hash).
  return h1 | 0;
}

export function computeShodanFaviconHash(faviconBytes: Buffer): {
  shodanHash: number;
  sha256: string;
} {
  const b64 = faviconBytes.toString('base64');
  const wrapped = b64.length > 0 ? `${b64.replace(/.{1,76}/g, '$&\n')}` : '';
  return {
    shodanHash: murmurHash3x86_32(wrapped, 0),
    sha256: crypto.createHash('sha256').update(faviconBytes).digest('hex'),
  };
}

function findChromiumExecutable(): string | null {
  const envPath = process.env.CHROMIUM_PATH?.trim() || process.env.PUPPETEER_EXECUTABLE_PATH?.trim();
  if (envPath && fs.existsSync(envPath)) return envPath;

  const fixedCandidates = [
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
    '/ms-playwright/chromium_headless_shell-1247/chrome-headless-shell-linux64/chrome-headless-shell',
  ];
  for (const candidate of fixedCandidates) {
    if (fs.existsSync(candidate)) return candidate;
  }

  try {
    if (fs.existsSync('/ms-playwright')) {
      for (const dir of fs.readdirSync('/ms-playwright')) {
        if (!dir.startsWith('chromium')) continue;
        const p1 = `/ms-playwright/${dir}/chrome-linux/chrome`;
        const p2 = `/ms-playwright/${dir}/chrome-headless-shell-linux64/chrome-headless-shell`;
        if (fs.existsSync(p1)) return p1;
        if (fs.existsSync(p2)) return p2;
      }
    }
  } catch {
    // Ignore permission errors scanning /ms-playwright.
  }

  return null;
}

function extractContactsAndHydration(html: string, pageUrl: string, renderedText?: string) {
  const textCorpus = `${html}\n${renderedText ?? ''}`;
  const emails = new Set<string>();
  const phones = new Set<string>();
  const externalDomains = new Set<string>();
  const trackerIds = new Set<string>();
  const images = new Set<string>();

  for (const m of textCorpus.matchAll(/mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi)) {
    emails.add(m[1].toLowerCase());
  }
  for (const m of textCorpus.matchAll(/\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g)) {
    const candidate = m[1].toLowerCase();
    if (!/\.(png|jpg|jpeg|gif|svg|webp|woff|css|js)$/i.test(candidate)) {
      emails.add(candidate);
    }
  }

  for (const m of textCorpus.matchAll(/tel:([+\d().\s-]{7,24})/gi)) {
    const d = m[1].replace(/\D/g, '');
    if (d.length >= 7 && d.length <= 15) {
      phones.add(m[1].trim().startsWith('+') ? `+${d}` : d);
    }
  }

  for (const m of textCorpus.matchAll(/\b(G-[A-Z0-9]{8,12}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,9})\b/g)) {
    trackerIds.add(m[1]);
  }

  let baseHost = '';
  try {
    baseHost = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    // Ignore.
  }

  for (const m of html.matchAll(/(?:href|src)=["']((?:https?:\/\/)[^"'\s<>]+)["']/gi)) {
    try {
      const u = new URL(m[1]);
      if (isPrivateIpLiteral(u.hostname)) continue;
      if (u.hostname.toLowerCase() !== baseHost) {
        externalDomains.add(u.hostname.toLowerCase());
      }
      if (/\.(png|jpe?g|webp|gif|svg)(\?|$)/i.test(u.pathname)) {
        images.add(u.toString());
      }
    } catch {
      // Ignore malformed URLs.
    }
  }

  // Extract Next.js / Nuxt / JSON-LD structured payloads if present.
  const structuredHints: Record<string, unknown> = {};
  const nextDataMatch = html.match(/<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i);
  if (nextDataMatch?.[1]) {
    try {
      const parsed = JSON.parse(nextDataMatch[1]) as { page?: string; buildId?: string; props?: { pageProps?: Record<string, unknown> } };
      structuredHints.nextJs = {
        page: parsed.page ?? null,
        buildId: parsed.buildId ?? null,
        propKeys: parsed.props?.pageProps ? Object.keys(parsed.props.pageProps).slice(0, 20) : [],
      };
    } catch {
      // Ignore non-JSON script tag.
    }
  }

  const ldMatches = Array.from(
    html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi),
  ).slice(0, 4);
  if (ldMatches.length > 0) {
    const ldTypes: string[] = [];
    for (const m of ldMatches) {
      try {
        const obj = JSON.parse(m[1]) as { '@type'?: unknown };
        if (typeof obj['@type'] === 'string') ldTypes.push(obj['@type']);
      } catch {
        // Ignore invalid JSON-LD.
      }
    }
    if (ldTypes.length > 0) structuredHints.jsonLdTypes = ldTypes;
  }

  return {
    emails: Array.from(emails).slice(0, 30),
    phones: Array.from(phones).slice(0, 20),
    trackerIds: Array.from(trackerIds).slice(0, 20),
    externalDomains: Array.from(externalDomains).slice(0, 30),
    images: Array.from(images).slice(0, 15),
    structuredHints,
  };
}

async function inspectTlsCertificateDetails(
  host: string,
  port = 443,
  servername?: string,
): Promise<{
  reachable: boolean;
  subjectCn: string | null;
  subjectOrg: string | null;
  issuerCn: string | null;
  issuerOrg: string | null;
  fingerprint256: string | null;
  serialNumber: string | null;
  validFrom: string | null;
  validTo: string | null;
  subjectAltNames: string[];
  error?: string;
}> {
  if (isPrivateIpLiteral(host)) {
    return {
      reachable: false,
      subjectCn: null,
      subjectOrg: null,
      issuerCn: null,
      issuerOrg: null,
      fingerprint256: null,
      serialNumber: null,
      validFrom: null,
      validTo: null,
      subjectAltNames: [],
      error: 'Private IP blocked',
    };
  }
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername: servername ?? (net.isIP(host) === 0 ? host : undefined),
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const rawSan = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
          const sans = rawSan
            .split(',')
            .map((part) => part.trim())
            .filter((part) => part.startsWith('DNS:'))
            .map((part) => part.slice(4).trim().toLowerCase())
            .filter(Boolean)
            .slice(0, 40);

          const subj = (cert.subject ?? {}) as Record<string, string | string[] | undefined>;
          const iss = (cert.issuer ?? {}) as Record<string, string | string[] | undefined>;
          const pick = (v: string | string[] | undefined) =>
            Array.isArray(v) ? v[0] ?? null : typeof v === 'string' ? v : null;

          resolve({
            reachable: Boolean(cert.fingerprint256 || subj.CN || sans.length > 0),
            subjectCn: pick(subj.CN),
            subjectOrg: pick(subj.O),
            issuerCn: pick(iss.CN),
            issuerOrg: pick(iss.O),
            fingerprint256: typeof cert.fingerprint256 === 'string' ? cert.fingerprint256 : null,
            serialNumber: typeof cert.serialNumber === 'string' ? cert.serialNumber : null,
            validFrom: typeof cert.valid_from === 'string' ? cert.valid_from : null,
            validTo: typeof cert.valid_to === 'string' ? cert.valid_to : null,
            subjectAltNames: Array.from(new Set(sans)),
          });
        } finally {
          socket.end();
        }
      },
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        reachable: false,
        subjectCn: null,
        subjectOrg: null,
        issuerCn: null,
        issuerOrg: null,
        fingerprint256: null,
        serialNumber: null,
        validFrom: null,
        validTo: null,
        subjectAltNames: [],
        error: 'TLS timeout',
      });
    });
    socket.on('error', (err) => {
      resolve({
        reachable: false,
        subjectCn: null,
        subjectOrg: null,
        issuerCn: null,
        issuerOrg: null,
        fingerprint256: null,
        serialNumber: null,
        validFrom: null,
        validTo: null,
        subjectAltNames: [],
        error: err.message,
      });
    });
  });
}

async function fetchBinaryLimited(
  url: string,
  options: { timeoutMs?: number; maxBytes?: number; fetchImpl?: typeof fetch },
  helpers: AdvancedToolHelpers,
): Promise<{ status: number; contentType: string; bytes: Buffer; url: string }> {
  const doFetch = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 6000);
  const maxBytes = options.maxBytes ?? 262_144;
  try {
    let currentUrl = url;
    for (let hop = 0; hop <= 3; hop += 1) {
      const safe = helpers.sanitizeExternalUrl(currentUrl);
      if (!safe) throw new Error('Blocked or invalid URL.');
      const parsed = new URL(safe);
      if (!options.fetchImpl && net.isIP(parsed.hostname) === 0) {
        const recs = await dns.lookup(parsed.hostname, { all: true, verbatim: true });
        if (recs.some((r) => helpers.isBlockedIpAddress(r.address))) {
          throw new Error('Redirect resolved to private/reserved IP.');
        }
      }
      const res = await doFetch(safe, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': USER_AGENT },
      });
      const loc = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && loc) {
        currentUrl = new URL(loc, safe).toString();
        continue;
      }
      const buf = Buffer.from(await res.arrayBuffer()).subarray(0, maxBytes);
      return {
        status: res.status,
        contentType: res.headers.get('content-type') ?? '',
        bytes: buf,
        url: safe,
      };
    }
    throw new Error('Exceeded redirects.');
  } finally {
    clearTimeout(timer);
  }
}

export async function executeExtendedOsintTool(
  toolName: string,
  args: Record<string, unknown>,
  ctx: OsintToolContext,
  helpers: AdvancedToolHelpers,
): Promise<OsintToolResult | null> {
  switch (toolName) {
    case 'ip_osint_lookup': {
      const rawIp = pickStringArg(args, ['ip', 'target', 'host', 'address'])
        .replace(/^\[|\]$/g, '')
        .toLowerCase();
      if (!rawIp || !isIpLiteral(rawIp)) {
        return { ok: false, summary: 'Provide a valid public IPv4 or IPv6 address.', data: { error: 'Invalid IP.' } };
      }
      if (isPrivateIpLiteral(rawIp) || helpers.isBlockedIpAddress(rawIp)) {
        return {
          ok: false,
          summary: 'Private, loopback, or reserved IP addresses are blocked.',
          data: { error: 'Blocked private/reserved IP.' },
        };
      }

      const [ptrRes, rdapRes, shodanRes, geoRes, tlsRes] = await Promise.allSettled([
        ctx.fetchImpl ? Promise.resolve([] as string[]) : dns.reverse(rawIp).catch(() => [] as string[]),
        helpers.fetchTextLimited(`https://rdap.org/ip/${encodeURIComponent(rawIp)}`, {
          accept: 'application/rdap+json,application/json',
          timeoutMs: 6500,
          fetchImpl: ctx.fetchImpl,
        }),
        helpers.fetchTextLimited(`https://internetdb.shodan.io/${encodeURIComponent(rawIp)}`, {
          accept: 'application/json',
          timeoutMs: 6000,
          fetchImpl: ctx.fetchImpl,
        }),
        helpers.fetchTextLimited(`https://ipwho.is/${encodeURIComponent(rawIp)}`, {
          accept: 'application/json',
          timeoutMs: 6000,
          fetchImpl: ctx.fetchImpl,
        }),
        ctx.fetchImpl ? Promise.resolve(null) : inspectTlsCertificateDetails(rawIp, 443),
      ]);

      const ptrHostnames = ptrRes.status === 'fulfilled' ? ptrRes.value.slice(0, 10) : [];

      let rdap: Record<string, unknown> | null = null;
      if (rdapRes.status === 'fulfilled' && rdapRes.value.status === 200) {
        try {
          const r = JSON.parse(rdapRes.value.body) as {
            handle?: string;
            name?: string;
            type?: string;
            country?: string;
            startAddress?: string;
            endAddress?: string;
            cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
            entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
          };
          const cidr = r.cidr0_cidrs?.[0]
            ? `${r.cidr0_cidrs[0].v4prefix ?? r.cidr0_cidrs[0].v6prefix}/${r.cidr0_cidrs[0].length}`
            : r.startAddress && r.endAddress
              ? `${r.startAddress} - ${r.endAddress}`
              : null;
          let orgName: string | null = null;
          for (const ent of r.entities ?? []) {
            const vcard = Array.isArray(ent.vcardArray) ? ent.vcardArray[1] : null;
            if (Array.isArray(vcard)) {
              for (const entry of vcard) {
                if (Array.isArray(entry) && entry[0] === 'fn' && typeof entry[3] === 'string') {
                  orgName = entry[3];
                  break;
                }
              }
            }
            if (orgName) break;
          }
          rdap = {
            handle: r.handle ?? null,
            networkName: r.name ?? null,
            country: r.country ?? null,
            cidr,
            organization: orgName,
          };
        } catch {
          // Ignore malformed RDAP JSON.
        }
      }

      let shodan: {
        status: 'ok' | 'not_indexed' | 'unknown';
        ports: number[];
        cpes: string[];
        hostnames: string[];
        tags: string[];
        vulns: string[];
      } = { status: 'unknown', ports: [], cpes: [], hostnames: [], tags: [], vulns: [] };
      if (shodanRes.status === 'fulfilled') {
        if (shodanRes.value.status === 404) {
          shodan = { status: 'not_indexed', ports: [], cpes: [], hostnames: [], tags: [], vulns: [] };
        } else if (shodanRes.value.status === 200) {
          try {
            const s = JSON.parse(shodanRes.value.body) as {
              ports?: number[];
              cpes?: string[];
              hostnames?: string[];
              tags?: string[];
              vulns?: string[];
            };
            shodan = {
              status: 'ok',
              ports: s.ports ?? [],
              cpes: (s.cpes ?? []).slice(0, 20),
              hostnames: (s.hostnames ?? []).slice(0, 25),
              tags: s.tags ?? [],
              vulns: (s.vulns ?? []).slice(0, 30),
            };
          } catch {
            // Keep unknown.
          }
        }
      }

      let geo: Record<string, unknown> | null = null;
      if (geoRes.status === 'fulfilled' && geoRes.value.status === 200) {
        try {
          const g = JSON.parse(geoRes.value.body) as Record<string, unknown>;
          if (g.success !== false) {
            const conn = (g.connection ?? {}) as Record<string, unknown>;
            geo = {
              country: g.country ?? null,
              region: g.region ?? null,
              city: g.city ?? null,
              asn: conn.asn ?? null,
              isp: conn.isp ?? null,
              org: conn.org ?? null,
              domain: conn.domain ?? null,
            };
          }
        } catch {
          // Ignore malformed geo JSON.
        }
      }

      const tlsCert = tlsRes.status === 'fulfilled' && tlsRes.value?.reachable ? tlsRes.value : null;
      const linkedHostnames = Array.from(
        new Set([...ptrHostnames, ...shodan.hostnames, ...(tlsCert?.subjectAltNames ?? [])]),
      )
        .filter((h) => !isPrivateIpLiteral(h))
        .slice(0, 30);

      return {
        ok: true,
        summary: `${rawIp}: ${(rdap?.networkName as string) ?? (geo?.isp as string) ?? 'public IP'} · ${shodan.ports.length} port(s), ${shodan.vulns.length} CVE(s), ${linkedHostnames.length} linked hostname(s)`,
        data: {
          ip: rawIp,
          ptrHostnames,
          rdap,
          geo,
          shodan,
          tlsCert,
          linkedHostnames,
        },
      };
    }

    case 'js_rendered_scrape': {
      const safeUrl = coercePublicUrl(pickStringArg(args, ['url', 'target', 'domain']));
      if (!safeUrl) {
        return {
          ok: false,
          summary: 'URL rejected (must be a public http/https URL).',
          data: { error: 'Invalid or blocked URL.' },
        };
      }
      const waitMsRaw = Number(args.waitMs ?? 900);
      const waitMs = Number.isFinite(waitMsRaw) ? Math.min(Math.max(waitMsRaw, 0), 3000) : 900;

      const parsedUrl = new URL(safeUrl);
      if (!ctx.fetchImpl && net.isIP(parsedUrl.hostname) === 0) {
        const resolved = await dns.lookup(parsedUrl.hostname, { all: true, verbatim: true }).catch(() => []);
        if (resolved.length === 0) {
          return {
            ok: false,
            summary: `Hostname ${parsedUrl.hostname} did not resolve (unknown).`,
            data: { url: safeUrl, status: 'unknown', error: 'DNS resolution failed.' },
          };
        }
        if (resolved.some((r) => helpers.isBlockedIpAddress(r.address))) {
          return {
            ok: false,
            summary: 'Target hostname resolved to a private or reserved IP.',
            data: { error: 'Blocked private IP resolution.' },
          };
        }
      }

      const chromiumExe = !ctx.fetchImpl ? findChromiumExecutable() : null;
      if (chromiumExe) {
        let browser: import('playwright-core').Browser | null = null;
        try {
          const { chromium } = await import('playwright-core');
          browser = await chromium.launch({
            executablePath: chromiumExe,
            headless: true,
            args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
          });
          const context = await browser.newContext({
            userAgent: USER_AGENT,
            ignoreHTTPSErrors: false,
          });
          const page = await context.newPage();
          const apiRequests = new Set<string>();

          // Network-layer SSRF prevention inside headless browser.
          await page.route('**/*', async (route) => {
            const reqUrl = route.request().url();
            const safeReq = helpers.sanitizeExternalUrl(reqUrl);
            if (!safeReq) {
              await route.abort();
              return;
            }
            try {
              const u = new URL(safeReq);
              if (net.isIP(u.hostname) !== 0) {
                if (helpers.isBlockedIpAddress(u.hostname)) {
                  await route.abort();
                  return;
                }
              } else {
                const recs = await dns.lookup(u.hostname, { all: true, verbatim: true }).catch(() => []);
                if (recs.some((r) => helpers.isBlockedIpAddress(r.address))) {
                  await route.abort();
                  return;
                }
              }
              const rType = route.request().resourceType();
              if (rType === 'xhr' || rType === 'fetch') {
                apiRequests.add(safeReq.slice(0, 220));
              }
              await route.continue();
            } catch {
              await route.abort();
            }
          });

          await page.goto(safeUrl, { waitUntil: 'domcontentloaded', timeout: 12_000 });
          if (waitMs > 0) {
            await page.waitForTimeout(waitMs);
          }

          const title = await page.title();
          const html = (await page.content()).slice(0, 250_000);
          const renderedText = (await page.evaluate(() => document.body?.innerText ?? '')).slice(0, 12_000);
          const contacts = extractContactsAndHydration(html, page.url(), renderedText);

          return {
            ok: true,
            summary: `Headless Chromium rendered ${page.url()}: ${contacts.emails.length} email(s), ${contacts.phones.length} phone(s), ${apiRequests.size} API/XHR request(s)`,
            data: {
              url: page.url(),
              renderMode: 'headless_chromium',
              chromiumAvailable: true,
              title: title || null,
              excerpt: renderedText.slice(0, 4000),
              apiRequests: Array.from(apiRequests).slice(0, 25),
              ...contacts,
              note: 'Untrusted external page content.',
            },
          };
        } catch {
          // Fall through cleanly to static hydration extraction if Chromium fails to launch.
        } finally {
          await browser?.close().catch(() => {});
        }
      }

      // Clean SSRF-safe fallback extracting SSR/hydration JSON + inline API endpoints.
      try {
        const res = await helpers.fetchTextLimited(safeUrl, {
          method: 'GET',
          maxBytes: 250_000,
          fetchImpl: ctx.fetchImpl,
        });
        if (isBlockedOrChallengeHtml(res.status, res.body)) {
          return {
            ok: false,
            summary: `HTTP ${res.status} bot challenge/blocked on ${res.url} (unknown)`,
            data: { url: res.url, status: 'unknown', httpStatus: res.status, blockedByWaf: true },
          };
        }
        const contacts = extractContactsAndHydration(res.body, res.url);
        const inlineApiMatches = Array.from(
          new Set(
            Array.from(res.body.matchAll(/["']((?:https?:\/\/[^"'\s]+|\/api\/[a-zA-Z0-9/_-]+))["']/g))
              .map((m) => m[1])
              .slice(0, 20),
          ),
        );
        const titleMatch = res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 180) : null;

        return {
          ok: true,
          summary: `SPA hydration fallback scraped ${res.url} (Chromium unavailable): ${contacts.emails.length} email(s), ${contacts.phones.length} phone(s), ${inlineApiMatches.length} script endpoint(s)`,
          data: {
            url: res.url,
            renderMode: 'static_hydration_fallback',
            chromiumAvailable: Boolean(chromiumExe),
            title,
            excerpt: res.body
              .replace(/<script[\s\S]*?<\/script>/gi, ' ')
              .replace(/<style[\s\S]*?<\/style>/gi, ' ')
              .replace(/<[^>]+>/g, ' ')
              .replace(/\s+/g, ' ')
              .trim()
              .slice(0, 3000),
            apiRequests: inlineApiMatches,
            ...contacts,
          },
        };
      } catch (err) {
        return {
          ok: false,
          summary: `JS scrape unavailable for ${safeUrl}: ${err instanceof Error ? err.message : 'timeout'}`,
          data: { url: safeUrl, status: 'unknown', error: err instanceof Error ? err.message : 'Scrape failed' },
        };
      }
    }

    case 'breach_and_paste_lookup': {
      const rawTarget = pickStringArg(args, ['target', 'email', 'domain', 'username', 'phone', 'query']);
      if (!rawTarget) {
        return { ok: false, summary: 'target is required.', data: { error: 'target required.' } };
      }

      const detected = tryDetectScanInput(rawTarget);
      const targetValue = detected?.value ?? rawTarget;
      const targetType = detected?.type ?? 'username';

      const emailToCheck = targetType === 'email' ? targetValue : null;
      const domainToCheck =
        targetType === 'domain'
          ? targetValue
          : targetType === 'email'
            ? targetValue.split('@')[1]
            : null;

      let breachStatus: 'ok' | 'none' | 'unknown' | 'not_applicable' = 'not_applicable';
      let breaches: Array<{
        name: string;
        date: string | null;
        domain: string | null;
        exposedData: string[];
        verified: boolean | null;
        source: string;
      }> = [];

      const [xonRes, hibpCatalogRes, pasteRes] = await Promise.allSettled([
        emailToCheck
          ? helpers.fetchTextLimited(
              `https://api.xposedornot.com/v1/check-email/${encodeURIComponent(emailToCheck)}`,
              { accept: 'application/json', timeoutMs: 6500, fetchImpl: ctx.fetchImpl },
            )
          : Promise.resolve(null),
        domainToCheck
          ? helpers.fetchTextLimited('https://haveibeenpwned.com/api/v3/breaches', {
              accept: 'application/json',
              timeoutMs: 6500,
              maxBytes: 600_000,
              fetchImpl: ctx.fetchImpl,
            })
          : Promise.resolve(null),
        helpers.fetchTextLimited(
          `https://html.duckduckgo.com/html/?q=${encodeURIComponent(
            `(site:pastebin.com OR site:gist.github.com OR site:paste.ee OR site:rentry.co) "${targetValue}"`,
          )}`,
          {
            accept: 'text/html',
            timeoutMs: 6500,
            maxBytes: 180_000,
            fetchImpl: ctx.fetchImpl,
          },
        ),
      ]);

      if (emailToCheck) {
        breachStatus = 'unknown';
        if (xonRes.status === 'fulfilled' && xonRes.value) {
          if (xonRes.value.status === 404) {
            breachStatus = 'none';
          } else if (xonRes.value.status === 200) {
            try {
              const parsed = JSON.parse(xonRes.value.body) as {
                Error?: string;
                breaches?: string[][];
                ExposedBreaches?: { breaches_details?: Array<{ breach?: string; domain?: string; xposed_date?: string; xposed_data?: string }> };
              };
              if (parsed.Error && /not found/i.test(parsed.Error)) {
                breachStatus = 'none';
              } else {
                const details = parsed.ExposedBreaches?.breaches_details ?? [];
                if (details.length > 0) {
                  breachStatus = 'ok';
                  breaches.push(
                    ...details.slice(0, 20).map((b) => ({
                      name: b.breach ?? 'Unknown breach',
                      date: b.xposed_date ?? null,
                      domain: b.domain ?? null,
                      exposedData: b.xposed_data ? b.xposed_data.split(';').map((s) => s.trim()).filter(Boolean) : [],
                      verified: null,
                      source: 'xposedornot',
                    })),
                  );
                } else if (Array.isArray(parsed.breaches?.[0]) && parsed.breaches[0].length > 0) {
                  breachStatus = 'ok';
                  breaches.push(
                    ...parsed.breaches[0].slice(0, 25).map((name) => ({
                      name: String(name),
                      date: null,
                      domain: null,
                      exposedData: [],
                      verified: null,
                      source: 'xposedornot',
                    })),
                  );
                } else {
                  breachStatus = 'none';
                }
              }
            } catch {
              breachStatus = 'unknown';
            }
          }
        }
      }

      if (domainToCheck && hibpCatalogRes.status === 'fulfilled' && hibpCatalogRes.value?.status === 200) {
        try {
          const catalog = JSON.parse(hibpCatalogRes.value.body) as Array<{
            Name?: string;
            Title?: string;
            Domain?: string;
            BreachDate?: string;
            DataClasses?: string[];
            IsVerified?: boolean;
          }>;
          if (Array.isArray(catalog)) {
            const matched = catalog.filter(
              (b) => b.Domain && b.Domain.toLowerCase() === domainToCheck.toLowerCase(),
            );
            if (breachStatus === 'not_applicable' || breachStatus === 'unknown') {
              breachStatus = matched.length > 0 ? 'ok' : 'none';
            } else if (matched.length > 0) {
              breachStatus = 'ok';
            }
            for (const b of matched.slice(0, 15)) {
              const name = b.Title || b.Name || 'Unknown';
              if (!breaches.some((existing) => existing.name.toLowerCase() === name.toLowerCase())) {
                breaches.push({
                  name,
                  date: b.BreachDate ?? null,
                  domain: b.Domain ?? domainToCheck,
                  exposedData: b.DataClasses ?? [],
                  verified: Boolean(b.IsVerified),
                  source: 'hibp_public_catalog',
                });
              }
            }
          }
        } catch {
          // Ignore malformed catalog JSON.
        }
      }

      let pasteSearchStatus: 'ok' | 'unknown' = 'unknown';
      const pasteHits: Array<{ title: string; url: string; site: string; snippet: string }> = [];
      if (pasteRes.status === 'fulfilled' && pasteRes.value.status === 200) {
        pasteSearchStatus = 'ok';
        const anchorRe = /<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
        const snippetRe = /<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/a>/gi;
        const anchors = Array.from(pasteRes.value.body.matchAll(anchorRe));
        const snippets = Array.from(pasteRes.value.body.matchAll(snippetRe));
        const needle = targetValue.toLowerCase();

        for (let i = 0; i < Math.min(anchors.length, 10); i += 1) {
          let href = anchors[i][1];
          try {
            const parsed = new URL(href, 'https://html.duckduckgo.com');
            const uddg = parsed.searchParams.get('uddg');
            if (uddg) href = uddg;
          } catch {
            // Keep original.
          }
          const safeUrl = helpers.sanitizeExternalUrl(href);
          if (!safeUrl) continue;
          const title = anchors[i][2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
          const snippet = (snippets[i]?.[1] ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
          const combined = `${title} ${snippet} ${safeUrl}`.toLowerCase();
          if (!combined.includes(needle)) continue;
          pasteHits.push({
            title: title || safeUrl,
            url: safeUrl,
            site: new URL(safeUrl).hostname.toLowerCase(),
            snippet: snippet.slice(0, 240),
          });
        }
      }

      return {
        ok: true,
        summary: `${targetValue}: breachStatus=${breachStatus} (${breaches.length} public breach record(s)), pasteSearch=${pasteSearchStatus} (${pasteHits.length} public paste hit(s))`,
        data: {
          target: targetValue,
          targetType,
          breachStatus,
          breaches,
          pasteSearchStatus,
          pasteHits,
          note: 'Public breach metadata & paste index only. No private passwords or stolen dumps queried.',
        },
      };
    }

    case 'favicon_and_ssl_pivot': {
      const raw = pickStringArg(args, ['target', 'domain', 'url', 'host']);
      if (!raw) {
        return { ok: false, summary: 'target is required.', data: { error: 'target required.' } };
      }

      const domain = helpers.validatePublicDomain(raw);
      const baseOrigin = `https://${domain}`;

      let iconCandidateUrl = `${baseOrigin}/favicon.ico`;
      try {
        const pageRes = await helpers.fetchTextLimited(`${baseOrigin}/`, {
          method: 'GET',
          maxBytes: 90_000,
          timeoutMs: 5000,
          fetchImpl: ctx.fetchImpl,
        });
        const iconTag = pageRes.body.match(/<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*>/i)?.[0];
        const href = iconTag?.match(/href=["']([^"']+)["']/i)?.[1];
        if (href) {
          const resolved = helpers.sanitizeExternalUrl(new URL(href, pageRes.url).toString());
          if (resolved) iconCandidateUrl = resolved;
        }
      } catch {
        // Keep /favicon.ico default.
      }

      const [favSettled, tlsSettled] = await Promise.allSettled([
        fetchBinaryLimited(iconCandidateUrl, { timeoutMs: 5000, fetchImpl: ctx.fetchImpl }, helpers),
        ctx.fetchImpl ? Promise.resolve(null) : inspectTlsCertificateDetails(domain, 443, domain),
      ]);
      const favRes = favSettled.status === 'fulfilled' ? favSettled.value : null;
      const tlsCert = tlsSettled.status === 'fulfilled' ? tlsSettled.value : null;

      let favicon: {
        url: string;
        status: 'ok' | 'not_found' | 'unknown';
        bytes: number;
        shodanHash: number | null;
        sha256: string | null;
        shodanQueryUrl: string | null;
      } = {
        url: iconCandidateUrl,
        status: 'unknown',
        bytes: 0,
        shodanHash: null,
        sha256: null,
        shodanQueryUrl: null,
      };

      if (favRes) {
        if (favRes.status === 200 && favRes.bytes.length > 0 && !favRes.contentType.toLowerCase().includes('text/html')) {
          const { shodanHash, sha256 } = computeShodanFaviconHash(favRes.bytes);
          favicon = {
            url: favRes.url,
            status: 'ok',
            bytes: favRes.bytes.length,
            shodanHash,
            sha256,
            shodanQueryUrl: `https://www.shodan.io/search?query=http.favicon.hash%3A${shodanHash}`,
          };
        } else if (favRes.status === 404) {
          favicon = { ...favicon, status: 'not_found' };
        }
      }

      // Discover co-owned domains from TLS SANs (excluding target itself).
      const sanDomains = (tlsCert?.subjectAltNames ?? [])
        .map((d) => d.replace(/^\*\./, ''))
        .filter((d) => d && d !== domain && !isPrivateIpLiteral(d))
        .slice(0, 30);

      let orgCrtDomains: string[] = [];
      if (tlsCert?.subjectOrg) {
        try {
          const crtRes = await helpers.fetchTextLimited(
            `https://crt.sh/?O=${encodeURIComponent(tlsCert.subjectOrg)}&output=json`,
            { accept: 'application/json', timeoutMs: 6000, maxBytes: 250_000, fetchImpl: ctx.fetchImpl },
          );
          if (crtRes.status === 200) {
            const rows = safeJsonParse<Array<{ name_value?: string }>>(crtRes.body);
            if (Array.isArray(rows)) {
              const set = new Set<string>();
              for (const row of rows.slice(0, 200)) {
                for (const entry of String(row.name_value ?? '').split('\n')) {
                  const clean = entry.trim().toLowerCase().replace(/^\*\./, '');
                  if (clean && clean !== domain && clean.includes('.') && !isPrivateIpLiteral(clean)) {
                    set.add(clean);
                  }
                }
              }
              orgCrtDomains = Array.from(set).slice(0, 25);
            }
          }
        } catch {
          // crt.sh org query optional.
        }
      }

      const pivotDomains = Array.from(new Set([...sanDomains, ...orgCrtDomains])).slice(0, 30);

      return {
        ok: true,
        summary: `${domain}: faviconHash=${favicon.shodanHash ?? favicon.status}, TLS org=${tlsCert?.subjectOrg ?? 'none'}, ${pivotDomains.length} SAN/cert pivot domain(s)`,
        data: {
          domain,
          favicon,
          tlsCert,
          sanDomains,
          orgCrtDomains,
          pivotDomains,
        },
      };
    }

    default:
      return null;
  }
}
