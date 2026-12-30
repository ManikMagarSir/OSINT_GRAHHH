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
- `scripts/check-pins.ts` — fails exit 1 if any `PIN_REQUIRED` placeholder remains in `.env` or `docker-compose.yml`
- `scripts/migrate.ts` — transactional SQL migration runner
- `src/gateway/` — Gateway API (`app.ts`), production server (`server.ts`), config/pin validation (`config.ts`), `scrypt`/HMAC crypto (`crypto.ts`), target/scope/PII validation (`validation.ts`), 30-day verification logic (`verification.ts`), PostgreSQL & test stores (`store.ts`), tests (`gateway.test.ts`)
- `src/` — Gateway React UI (session bearer tokens held strictly in memory, never `localStorage`)

## Setup (Requires Docker + PostgreSQL)

1. Copy `.env.example` to `.env`.
2. Fill in `POSTGRES_PASSWORD`, `DATABASE_URL`, and optional `SMTP_*` values.
3. Replace every `PIN_REQUIRED_*` value with an immutable `sha256:<64 hex>` image digest or full 40-char Git commit SHA.
4. Verify pins:
   ```bash
   npx tsx scripts/check-pins.ts
   ```
5. Start PostgreSQL and the Gateway:
   ```bash
   docker compose up -d --build
   ```
6. Run migrations (automatically mounted into `/docker-entrypoint-initdb.d` on fresh volume, or explicitly):
   ```bash
   npx tsx scripts/migrate.ts
   ```
7. Open `http://127.0.0.1:3000` and complete the one-time initial admin setup (locks permanently after the first user is created).

## Gateway API (Phase 2)

| Route | Auth / Scope | Notes |
|---|---|---|
| `GET /healthz` | Public | Minimal `{ "status": "ok" }` |
| `GET /auth/status` | Public | Reports whether initial admin setup is still open |
| `POST /auth/setup` | Public (one-time) | Creates first admin account; returns `409` once locked |
| `POST /auth/login` | Public | Rate-limited; issues CSPRNG bearer token (SHA-256 hash stored) |
| `POST /auth/logout` | Bearer | Revokes session hash |
| `GET /auth/me` | Bearer | Current user profile |
| `POST /auth/users` | Admin | Creates additional `owner` or `admin` account |
| `GET /targets` | Bearer | Owner's targets only |
| `POST /targets` | Bearer | Validates/normalizes; starts unverified |
| `GET /targets/:id` | Owner | Returns `403` for another user |
| `POST /targets/:id/verify/challenge` | Owner | Issues DNS TXT token, email OTP (fails closed `503` without SMTP), or bio token (gated `501` until Phase 4) |
| `POST /targets/:id/verify` | Owner | Checks proof (or issues challenge if `{ action: "challenge" }`); sets 30-day expiry |
| `DELETE /targets/:id` | Owner | Cascades jobs, findings, and challenges; preserves audit log entry |
| `POST /targets/:id/scans` | Owner + Verified | Returns `403` on unverified, expired, or another user's target; returns `501` once authorized until Phase 3/4 adapters are provided |
| `GET /scans/:id` | Owner | Returns `403` for another user |
| `GET /targets/:id/findings` | Owner + Verified | Returns `403` on unverified, expired, or another user's target |
| `GET /targets/:id/report` | Owner + Verified | JSON report now; Markdown export in Phase 6 |
| `GET /audit-log` | Bearer | Own events (`admin` sees all) |

## Verification & Testing Status

- **Ran in this environment (no Docker / no PostgreSQL):**
  - `npx --yes tsx --test src/gateway/gateway.test.ts` (uses in-memory test store — **not** counted as a PostgreSQL integration test)
  - `npx tsx scripts/check-pins.ts` (confirmed exit code 1 while `PIN_REQUIRED_*` placeholders remain)
  - `npm run lint` (`tsc --noEmit`) and `npm run build` (`vite build`)
- **You must run (Docker / PostgreSQL required):**
  1. `docker compose config` and `docker compose up -d --build` (after replacing `PIN_REQUIRED_*` placeholders)
  2. `npx tsx scripts/migrate.ts` against real PostgreSQL, then verify `CHECK` constraints reject `home_address` / `leaked_password` inserts into `findings`
  3. End-to-end `curl` / HTTP tests against PostgreSQL-backed Gateway confirming persistence across restarts, atomic first-run setup under concurrency, and `403` on unverified/expired/cross-user scan attempts
  4. Real DNS TXT verification against a test domain you control and real SMTP delivery for email OTP

## Removal

```bash
docker compose down -v
rm -f .env
```
(Remove any DNS TXT `_exposure-audit.<domain>` records you added during verification.)
