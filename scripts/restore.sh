#!/usr/bin/env bash
set -euo pipefail

# Verifies checksum and restores a PostgreSQL backup created by scripts/backup.sh.
# Usage:
#   ./scripts/restore.sh backups/exposure_audit_20261230T120000Z.dump --confirm-restore

DUMP_FILE="${1:-}"
CONFIRM="${2:-}"

if [[ -z "${DUMP_FILE}" || ! -f "${DUMP_FILE}" ]]; then
  echo "Usage: $0 <path-to-dump-file> --confirm-restore"
  exit 1
fi

if [[ "${CONFIRM}" != "--confirm-restore" ]]; then
  echo "Refusing to overwrite database without --confirm-restore flag."
  exit 1
fi

if [[ -f "${DUMP_FILE}.sha256" ]]; then
  echo "Verifying SHA-256 checksum..."
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${DUMP_FILE}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "${DUMP_FILE}.sha256"
  fi
fi

if [[ -n "${DATABASE_URL:-}" ]] && command -v pg_restore >/dev/null 2>&1; then
  echo "Restoring backup into DATABASE_URL..."
  pg_restore --clean --if-exists --no-owner --no-acl -d "${DATABASE_URL}" "${DUMP_FILE}"
elif command -v docker >/dev/null 2>&1 && docker compose ps --status running postgres >/dev/null 2>&1; then
  echo "Restoring backup into running docker compose postgres service..."
  PG_DB="$(grep -E '^POSTGRES_DB=' .env 2>/dev/null | tail -n1 | cut -d'=' -f2- || true)"
  PG_DB="${PG_DB:-exposure_audit}"
  PG_USER="$(grep -E '^POSTGRES_USER=' .env 2>/dev/null | tail -n1 | cut -d'=' -f2- || true)"
  PG_USER="${PG_USER:-exposure_gateway}"
  docker compose exec -T postgres pg_restore --clean --if-exists --no-owner --no-acl -U "${PG_USER}" -d "${PG_DB}" < "${DUMP_FILE}"
else
  echo "Error: Neither DATABASE_URL+pg_restore nor a running docker compose postgres container was found."
  exit 1
fi

echo "Restore complete."
