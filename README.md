# Exposure Audit

A plug-and-play, single-user passive **OSINT** workbench for **domains**, **public IPs**, **email addresses**, **usernames**, and **phone numbers** — backed by **SQLite** (`node:sqlite`) locally or **PostgreSQL** in a separate Docker `db` container, plus an optional **autonomous AI investigator** powered by any OpenAI-compatible API.

Zero login walls, zero verification gates, zero manual database setup: enter a target and scan.

## Features

- **Auto-detecting input & Bulk scan** — Accepts domains/URLs, public IPv4/IPv6 addresses, email addresses, `@usernames`, and E.164/local phone numbers (`+14155552671`), with manual type override and newline-separated batch scanning.
- **Unified Case Dossiers & Auto-Merged Graph** — Pivoting from any profile card, Wayback hit, email, domain, or graph node automatically links scans into one **Case Dossier** and merges multi-hop entities into a unified interactive target graph.
- **Wayback Machine Historical URL & Leak Discovery** — Built directly into both passive **Domain** & **Username** scans and a dedicated **Wayback** explorer tab. Queries Internet Archive CDX for archived web pages, direct snapshot links, and potentially leaked files (`.env`, `.git`, `.sql` dumps, backups, `wp-config`, `swagger`/`openapi`, keys/tokens), with one-click snapshot content extraction (`Inspect snapshot`).
- **Visual profiles & click-to-inspect drill-downs** — Pulls public avatars, page metadata, Gravatar JSON profiles, GitHub repos/commit emails, Shodan open ports/CVEs, favicon hashes, TLS SANs, public breach metadata, Wayback snapshots, and E.164 phone context on the first scan.
- **Deep passive checks (`Scan`)**:
  - **Domains:** DNS (`A`, `AAAA`, `NS`, `MX`, `TXT`, `CAA`), SPF/DMARC, common DKIM selectors, BIMI logo/record, DNSSEC & wildcard DNS, TLS certificate validity, SANs & protocol, HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`), cookie flag audit (values never stored), `/.well-known/security.txt`, favicon MurmurHash3 fingerprint (`http.favicon.hash`), public breach metadata, and Wayback Machine historical URL/leak discovery.
  - **Public IPs (`ip`):** PTR reverse DNS, RDAP/ASN allocation, geolocation, Shodan InternetDB open ports/CVEs/CPEs, and port 443 TLS certificate SANs.
  - **Emails:** Role-address detection, Gravatar public avatar & profile lookup, XposedOrNot + HIBP public breach catalog metadata & paste-site mentions, and mail-domain MX/SPF/DMARC/DKIM/BIMI posture.
  - **Usernames:** Multi-platform profile discovery across 12 public platforms (`github`, `gitlab`, `npm`, `pypi`, `hackernews`, `devto`, `keybase`, `dockerhub`, `gravatar`, `codepen`, `replit`, `reddit`) plus Wayback Machine historical URL discovery across public developer/social prefixes.
  - **Phones:** E.164 country/region/timezone parsing, WhatsApp/Telegram pivots, exact-digit filtered open-web public mentions, and optional `NUMVERIFY_API_KEY` carrier lookup (private caller-ID databases such as Truecaller are never guessed and always report `unknown` without credentials).
- **Autonomous AI Investigator (`AI Scan`)** — Connect any OpenAI-compatible provider (OpenAI, OpenRouter, Groq, DeepSeek, or local Ollama/LM Studio) to run multi-step investigations with **28 passive OSINT tools** and live SSE progress streaming (`tool_start`, `tool_done`, `finding`, `done`):
  - Core network & identity: `dns_lookup`, `email_auth_audit`, `tls_inspect`, `http_security_audit`, `subdomain_crt_lookup`, `rdap_lookup`, `shodan_internetdb_lookup`, `ip_osint_lookup`, `check_username_platforms`, `gravatar_check`, `github_osint_lookup`, `wayback_archive_lookup` (domains + usernames), `fetch_public_page`
  - Advanced discovery, SPAs, breaches & infrastructure pivots: `web_scraper_extract`, `js_rendered_scrape` (headless Chromium SPA extraction), `site_crawl_discovery`, `web_search_osint`, `wayback_page_snapshot`, `phone_osint_lookup`, `github_deep_search`, `pgp_keyserver_lookup`, `npm_pypi_osint`, `hackernews_osint_lookup`, `keybase_and_fediverse_lookup`, `reverse_infra_correlation`, `breach_and_paste_lookup`, `favicon_and_ssl_pivot`, `record_finding`
- **Executive Exports (Print / PDF, HTML, Markdown & JSON)** — Print-optimized client-side PDF dossier view (`Print / PDF`), downloadable standalone HTML dossiers, ranked Markdown reports, and full JSON exports including merged graphs and AI tool traces.

## Quick Start

### Option A: Plug-and-Play Docker (Separate `web` + `db` Containers, Exposed on LAN)

```bash
docker compose up -d --build
```

That starts two separate containers automatically:
- **`db`** (`postgres:17-alpine`) on an isolated internal Docker network (`internal: true`) with persistent `pg_data` storage — **never exposed on the LAN**.
- **`web`** (Node.js frontend + OSINT API) bound to `0.0.0.0:3000` (configurable via `WEB_PORT`), auto-initializing PostgreSQL tables on startup.

Open `http://<your-lan-ip>:3000` from any device on your local network (or `http://localhost:3000` on the host).

### Option B: Local Development (SQLite)

Requires **Node.js >= 22.5** (for built-in `node:sqlite`).

```bash
npm install
npm run dev
```

Open `http://127.0.0.1:3000` locally or `http://<your-lan-ip>:3000` on your LAN. The server binds to `0.0.0.0` by default and creates `.data/exposure-audit.sqlite` automatically.

## Configuration (100% Optional)

No `.env` file is needed for Docker Compose, local SQLite development, LAN exposure, or connecting to local Ollama / LM Studio instances (`http://127.0.0.1:11434/v1` locally or `http://host.docker.internal:11434/v1` from inside Docker).

All variables in `.env.example` are optional overrides:

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `WEB_PORT` | `3000` | Server port / LAN host port in Docker Compose |
| `BIND_HOST` | `0.0.0.0` | Network interface to bind (`127.0.0.1` restricts to local loopback) |
| `DATABASE_URL` | unset (SQLite) | PostgreSQL URI; auto-enables PostgreSQL store & schema init (auto-set in Compose) |
| `SQLITE_PATH` | `.data/exposure-audit.sqlite` | SQLite file path when `DATABASE_URL` is unset |
| `ALLOW_LOCAL_AI_BASE_URL` | `true` | Allows local/Docker-host/LAN HTTP AI endpoints (`false` forces HTTPS-only) |
| `AI_BASE_URL` / `AI_MODEL` / `AI_API_KEY` | empty | Optional first-boot AI Investigator pre-seed (otherwise configure in the UI) |
| `NUMVERIFY_API_KEY` | empty | Optional Numverify API key for phone carrier & line-type enrichment |

## API Endpoints

- `GET /healthz` — Health check (`{ "status": "ok", "storage": "sqlite" | "postgres" }`)
- `POST /api/scan` — Run instant passive scan (`{ input, type?, caseId? }`)
- `POST /api/wayback/discover` — Wayback Machine historical URL, snapshot & leaked-file discovery (`{ input, type?, limit? }`)
- `GET /api/cases` / `GET /api/cases/:id` / `DELETE /api/cases/:id` — List, open, or delete unified Case Dossiers & auto-merged graphs
- `GET /api/cases/:id/report?format=json|markdown|html` — Export unified multi-target dossier
- `GET /api/scans` / `GET /api/scans/:id` / `DELETE /api/scans/:id` — List, view, or delete saved scans & diffs
- `PATCH /api/findings/:id` — Update finding triage status and risk notes
- `GET /api/scans/:id/report?format=json|markdown|html` — Ranked report export with AI tool traces
- `POST /api/osint/inspect` — Click-to-inspect drill-down for profiles, IPs, Wayback snapshots, domains, emails, and phones
- `GET /api/ai/config` / `PUT /api/ai/config` / `POST /api/ai/test` / `GET /api/ai/tools` — AI provider config (keys masked in responses) and tool catalog
- `POST /api/ai/scan` / `POST /api/ai/scan/stream` — Autonomous AI investigation (JSON or SSE stream)

## Guardrails & Honesty Policy

- **Passive OSINT only:** Never performs active exploitation, credential brute-forcing, or fabricated breach/caller-ID guessing. Blocked, rate-limited, or unconfigured lookups explicitly report `unknown`.
- **SSRF protection:** All outbound HTTP(S), scraper, AI provider, and redirect targets reject loopback, private RFC1918, link-local, and cloud metadata IPs.
- **Key & UI safety:** AI API keys are stored only in local SQLite (`0600` directory/file permissions) and masked before leaving the server. External images use `referrerPolicy="no-referrer"`, and `javascript:` / `data:` URLs are stripped.

## Development & Verification

```bash
npm test      # Run scanner, OSINT tool, AI agent, and SQLite unit tests
npm run lint  # TypeScript type-check (tsc --noEmit)
npm run build # Production Vite client bundle
```
