#!/usr/bin/env bash
set -euo pipefail

# One-command self-hosted setup for Exposure Audit Gateway.
# Usage:
#   ./scripts/setup.sh
#   ./scripts/setup.sh --resolve-upstream   # also fetch latest open-asm/user-scanner SHAs & digests

RESOLVE_UPSTREAM=false
if [[ "${1:-}" == "--resolve-upstream" ]]; then
  RESOLVE_UPSTREAM=true
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required. Install Docker and Docker Compose first."
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: openssl is required to generate cryptographic secrets."
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example."
fi

set_env_if_empty_or_pin() {
  local key="$1"
  local value="$2"
  local current
  current="$(grep -E "^${key}=" .env | tail -n1 | cut -d'=' -f2- || true)"
  if [[ -z "${current}" || "${current}" == *"PIN_REQUIRED"* ]]; then
    if grep -qE "^${key}=" .env; then
      sed -i.bak "s|^${key}=.*|${key}=${value}|" .env && rm -f .env.bak
    else
      printf '%s=%s\n' "${key}" "${value}" >> .env
    fi
  fi
}

# Generate strong secrets if unset.
PG_PASS="$(grep -E "^POSTGRES_PASSWORD=" .env | tail -n1 | cut -d'=' -f2- || true)"
if [[ -z "${PG_PASS}" ]]; then
  PG_PASS="$(openssl rand -hex 24)"
  set_env_if_empty_or_pin "POSTGRES_PASSWORD" "${PG_PASS}"
fi

PG_DB="$(grep -E "^POSTGRES_DB=" .env | tail -n1 | cut -d'=' -f2- || true)"
PG_DB="${PG_DB:-exposure_audit}"
PG_USER="$(grep -E "^POSTGRES_USER=" .env | tail -n1 | cut -d'=' -f2- || true)"
PG_USER="${PG_USER:-exposure_gateway}"
set_env_if_empty_or_pin "DATABASE_URL" "postgresql://${PG_USER}:${PG_PASS}@postgres:5432/${PG_DB}"
set_env_if_empty_or_pin "SESSION_HMAC_SECRET" "$(openssl rand -hex 32)"
set_env_if_empty_or_pin "INITIAL_SETUP_TOKEN" "$(openssl rand -hex 24)"

# Resolve immutable image digests for PostgreSQL and Node.
echo "Resolving immutable image digests for PostgreSQL and Node..."
PG_DIGEST="$(docker buildx imagetools inspect postgres:16-alpine --format '{{json .Manifest.Digest}}' | tr -d '"')"
NODE_DIGEST="$(docker buildx imagetools inspect node:22-alpine --format '{{json .Manifest.Digest}}' | tr -d '"')"
set_env_if_empty_or_pin "POSTGRES_IMAGE_DIGEST" "${PG_DIGEST}"
set_env_if_empty_or_pin "NODE_IMAGE_DIGEST" "${NODE_DIGEST}"

if [[ "${RESOLVE_UPSTREAM}" == "true" ]]; then
  echo "Resolving upstream commit SHAs for open-asm and user-scanner..."
  OPEN_ASM_SHA="$(git ls-remote https://github.com/oasm-platform/open-asm.git HEAD | awk '{print $1}')"
  USER_SCANNER_SHA="$(git ls-remote https://github.com/kaifcodec/user-scanner.git HEAD | awk '{print $1}')"
  set_env_if_empty_or_pin "OPEN_ASM_COMMIT_SHA" "${OPEN_ASM_SHA}"
  set_env_if_empty_or_pin "USER_SCANNER_COMMIT_SHA" "${USER_SCANNER_SHA}"
  echo "Set OPEN_ASM_COMMIT_SHA=${OPEN_ASM_SHA}"
  echo "Set USER_SCANNER_COMMIT_SHA=${USER_SCANNER_SHA}"
  echo "Note: verify OPEN_ASM_IMAGE_DIGEST from your pinned open-asm release registry before running check-pins."
fi

echo "Validating dependency pins..."
npx tsx scripts/check-pins.ts

echo "Starting PostgreSQL and Exposure Audit Gateway..."
docker compose up -d --build

echo "Waiting for PostgreSQL to become healthy..."
until docker compose exec -T postgres pg_isready -U "${PG_USER}" -d "${PG_DB}" >/dev/null 2>&1; do
  sleep 1
done

echo "Applying database migrations..."
npx tsx scripts/migrate.ts

echo ""
echo "Ready! Open http://127.0.0.1:3000 to claim the first admin account."
echo "Read your one-time setup token with: grep '^INITIAL_SETUP_TOKEN=' .env"
echo "Reminder: deploy open-asm (Phase 3) on a dedicated VM with no other workloads or secrets."
