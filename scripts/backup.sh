#!/usr/bin/env bash
set -euo pipefail

# Creates a timestamped, checksummed PostgreSQL backup and prunes old backups.
# Usage:
#   ./scripts/backup.sh
#   BACKUP_RETENTION_DAYS=30 ./scripts/backup.sh

BACKUP_DIR="${BACKUP_DIR:-backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/exposure_audit_${TIMESTAMP}.dump"

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

if [[ -n "${DATABASE_URL:-}" ]] && command -v pg_dump >/dev/null 2>&1; then
  echo "Backing up PostgreSQL using DATABASE_URL..."
  pg_dump --format=custom --no-owner --no-acl "${DATABASE_URL}" > "${OUT_FILE}"
elif command -v docker >/dev/null 2>&1 && docker compose ps --status running postgres >/dev/null 2>&1; then
  echo "Backing up PostgreSQL from running docker compose service..."
  PG_DB="$(grep -E '^POSTGRES_DB=' .env 2>/dev/null | tail -n1 | cut -d'=' -f2- || true)"
  PG_DB="${PG_DB:-exposure_audit}"
  PG_USER="$(grep -E '^POSTGRES_USER=' .env 2>/dev/null | tail -n1 | cut -d'=' -f2- || true)"
  PG_USER="${PG_USER:-exposure_gateway}"
  docker compose exec -T postgres pg_dump --format=custom --no-owner --no-acl -U "${PG_USER}" -d "${PG_DB}" > "${OUT_FILE}"
else
  echo "Error: Neither DATABASE_URL+pg_dump nor a running docker compose postgres container was found."
  exit 1
fi

chmod 600 "${OUT_FILE}"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "${OUT_FILE}" > "${OUT_FILE}.sha256"
fi
chmod 600 "${OUT_FILE}.sha256" 2>/dev/null || true

echo "Backup written: ${OUT_FILE}"
if [[ -f "${OUT_FILE}.sha256" ]]; then
  echo "Checksum written: ${OUT_FILE}.sha256"
fi

# Prune old backups beyond retention window.
find "${BACKUP_DIR}" -maxdepth 1 -type f \( -name 'exposure_audit_*.dump' -o -name 'exposure_audit_*.dump.sha256' \) -mtime "+${RETENTION_DAYS}" -delete
echo "Retention cleanup complete (${RETENTION_DAYS} days)."
