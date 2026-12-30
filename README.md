# Exposure Audit Tool (Phase 2 — Gateway)

Self-hosted exposure audit tool for verified owners of domains, email addresses, and platform-scoped usernames.

## Architecture (Updated after Phase 1 Review)

```
Browser -> Gateway API + UI (auth, scope check, 30-day verification, audit log)
              |-> PostgreSQL (users, sessions, targets, verification_challenges,
              |               jobs, findings, audit_log)
              |-> Phase 3 (pending pinned spec): open-asm API on dedicated VM
              |-> Phase 4 (pending pinned spec): user-scanner worker (no curl_cffi, no proxies)
              |-> Phase 5 (pending): read-only graph rendered directly from PostgreSQL findings
              |-> Phase 6 (pending): ranked exposures & Markdown report export
```

Key architectural decisions:
- **Single UI:** The only UI is the Gateway's own (`src/`), covering login/initial setup, target verification, findings/report, and audit log. No separate preview demo exists.
- **`flowsint` removed:** Replaced by a read-only graph rendered directly from the Gateway's PostgreSQL `findings` table (Phase 5).
- **Mandatory dependency pins:** `.env.example` uses `PIN_REQUIRED_*` placeholders while coding, but both `scripts/check-pins.ts` and `src/gateway/server.ts` **fail startup immediately** if any `PIN_REQUIRED` placeholder remains or if any digest/SHA format is invalid.
- **`user-scanner` policy (Phase 4):** No `curl_cffi` TLS impersonation and no proxy rotation. Modules requiring them will be disabled and reported explicitly. Blocked/timeout results are recorded as `"unknown"`, never `"not found"`.
- **No guessed adapters or mocks:** Phase 3 (`open-asm`) and Phase 4 (`user-scanner`) adapters will not be written until you provide each tool's source and API spec at a pinned commit. Verified targets hitting `POST /targets/:id/scans` currently return `501 ADAPTER_NOT_CONFIGURED` after passing auth, ownership, and 30-day verification checks.

## Security Warning: `open-asm` Docker Socket (Phase 3)

`oasm-worker` mounts `/var/run/docker.sock` to spawn ephemeral scanner connector containers. That socket grants **root-equivalent privileges** on the Docker host.
Deploy `open-asm` on a **dedicated VM with no other workloads or secrets**, and reach its API only over a restricted private network link.

## Repository Layout

- `docker-compose.yml` — PostgreSQL + hardened non-root Gateway (`internal` network isolation)
- `Dockerfile` — multi-stage non-root Node container (`USER node`), runs `scripts/check-pins.ts` before starting
- `.env.example` — environment configuration with `PIN_REQUIRED_*` placeholders and zero hardcoded secrets
- `db/migrations/001_init.sql` — exact PostgreSQL tables (`users`, `targets`, `jobs`, `findings`, `audit_log`) plus `sessions` and `verification_challenges`, with `CHECK` constraints blocking prohibited PII types
- `db/migrations/002_indexes.sql` — uniqueness and query indexes
- `db/migrations/003_triage_history_rate_limits.sql` — adds finding triage notes/timestamps, job diff summaries (`jobs.summary_json`), `'gateway_passive'` tool support, and DB-backed `rate_limits`
- `scripts/check-pins.ts` — fails exit 1 if any `PIN_REQUIRED` placeholder remains in `.env` or `docker-compose.yml`
- `scripts/migrate.ts` — transactional SQL migration runner
- `scripts/backup.sh` & `scripts/restore.sh` — timestamped PostgreSQL `pg_dump` backups with SHA-256 checksums, retention pruning, and guarded restore (`--confirm-restore`)
- `src/gateway/` — Gateway API (`app.ts`), production server (`server.ts`), config/pin validation (`config.ts`), `scrypt`/HMAC crypto (`crypto.ts`), target/scope/PII validation (`validation.ts`), 30-day verification logic (`verification.ts`), passive domain checks (`passiveDomainAudit.ts`), graph (`graph.ts`), ranked report (`report.ts`), PostgreSQL & test stores (`store.ts`), local dev file store (`fileStore.ts`), unit tests (`gateway.test.ts`), PostgreSQL integration tests (`postgres.integration.test.ts`)
- `src/` — Gateway React UI (session bearer tokens held strictly in memory when multi-user auth is enabled, never `localStorage`)

## Quick Start

### Option A — Instant local run (no Docker needed, single-owner loopback mode)
```bash
npm install
npm run dev
```
Open `http://localhost:3000` — it opens straight into the dashboard with no login wall (`SINGLE_USER_MODE=true` default in local dev) and binds strictly to `127.0.0.1` so other hosts on your network cannot reach it. State is stored durably in `.data/gateway-dev.json` (`0600`). Domain/email/username ownership verification (`403` on unverified/expired targets) and private-IP SSRF blocking stay strictly enforced. Set `SINGLE_USER_MODE=false` to enable multi-user login and `INITIAL_SETUP_TOKEN`.

### Option B — One-command self-hosted Docker Compose (PostgreSQL + strict pins)
```bash
./scripts/setup.sh
```
This script generates strong secrets in `.env` (preserving existing values), resolves immutable `sha256` image digests for PostgreSQL and Node, runs `scripts/check-pins.ts` (startup still fails if any `PIN_REQUIRED_*` remains), builds the non-root Gateway image, starts PostgreSQL, and runs SQL migrations. Pass `--resolve-upstream` if you also want it to query `open-asm` and `user-scanner` HEAD commit SHAs from GitHub.

### Backups & Restore (PostgreSQL)
```bash
./scripts/backup.sh                                  # creates timestamped .dump + .sha256 in backups/
./scripts/restore.sh backups/<file>.dump --confirm-restore
```
Configure retention with `BACKUP_RETENTION_DAYS` (default `14`).

## Gateway API

| Route | Auth / Scope | Notes |
|---|---|---|
| `GET /healthz` | Public | Minimal `{ "status": "ok" }` |
| `GET /auth/status` | Public | Reports `needsInitialSetup` and active `storageMode` (`postgres` or `local-dev`) |
| `POST /auth/setup` | Public (one-time) | Creates first admin account; returns `409` once locked |
| `POST /auth/login` | Public | Rate-limited; issues CSPRNG bearer token (SHA-256 hash stored) |
| `POST /auth/logout` | Bearer | Revokes session hash |
| `GET /auth/me` | Bearer | Current user profile |
| `POST /auth/users` | Admin | Creates additional `owner` or `admin` account |
| `GET /targets` | Bearer | Owner's targets only |
| `POST /targets` | Bearer | Validates/normalizes; starts unverified |
| `GET /targets/:id` | Owner | Returns `403` for another user |
| `POST /targets/:id/verify/challenge` | Owner | Issues DNS TXT token, email OTP (real SMTP via `nodemailer`; `503` if unset), or bio token (`501` until Phase 4) |
| `POST /targets/:id/verify` | Owner | Checks proof (or issues challenge if `{ action: "challenge" }`); sets 30-day expiry |
| `DELETE /targets/:id` | Owner | Cascades jobs, findings, and challenges; preserves audit log entry |
| `POST /targets/:id/scans` | Owner + Verified | Returns `403` on unverified/expired/cross-user targets. Runs built-in passive DNS, DKIM/BIMI, DNSSEC, wildcard, TLS, HTTP headers/CSP, cookie-flag (values never stored), and `security.txt` checks for verified domains, recording scan diffs (`new`/`persisted`/`resolved`). Vulnerability & email/username external adapters return `501` until Phase 3/4 pinned specs are provided |
| `GET /targets/:id/scans` | Owner | Lists scan job history and diff counts for the target |
| `GET /scans/:id` | Owner | Returns `403` for another user |
| `GET /targets/:id/findings` | Owner + Verified | Normalized findings with `riskNote` and `updatedAt` for verified owner |
| `PATCH /targets/:id/findings/:findingId` | Owner + Verified | Updates finding triage status (`open`, `accepted`, `fixed`) and optional `riskNote` (max 1000 chars) |
| `GET /targets/:id/graph` | Owner + Verified | Read-only exposure graph nodes & edges derived from findings (`target`, `dns`, `mail`, `tls`, `http`, `policy`) |
| `GET /targets/:id/report` | Owner + Verified | Ranked JSON report with fix steps and risk notes (`?format=markdown` downloads Markdown) |
| `GET /audit-log` | Bearer | Own events (`admin` sees all) |

## Verification & Testing Status

- **Ran in this environment (no Docker / no PostgreSQL):**
  - `npx --yes tsx --test src/gateway/gateway.test.ts` (uses in-memory test store and temp file store — **not** counted as a PostgreSQL integration test)
  - `bash -n scripts/backup.sh && bash -n scripts/restore.sh`
  - `npx tsx scripts/check-pins.ts` (confirmed exit code 1 while `PIN_REQUIRED_*` placeholders remain)
  - `npm run lint` (`tsc --noEmit`) and `npm run build` (`vite build`)
- **You must run (Docker / PostgreSQL required):**
  1. `docker compose config` and `docker compose up -d --build` (after replacing `PIN_REQUIRED_*` placeholders)
  2. `npx tsx scripts/migrate.ts` against real PostgreSQL (applies `001`–`003`), then run `npm run test:pg` with `DATABASE_URL` pointing at an empty test database
  3. Test `./scripts/backup.sh` and `./scripts/restore.sh <file>.dump --confirm-restore` against real PostgreSQL
  4. Real DNS TXT verification against a test domain you control and real SMTP delivery for email OTP

## Removal

```bash
docker compose down -v
rm -f .env
```
(Remove any DNS TXT `_exposure-audit.<domain>` records you added during verification.)
