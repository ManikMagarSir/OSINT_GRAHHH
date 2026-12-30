-- =============================================================================
-- Exposure Audit Tool — Initial PostgreSQL Schema (Phase 2)
-- =============================================================================
-- Exact required tables from spec Section 6:
--   users(id, email, password_hash, role)
--   targets(id, owner_id, type, value, verified_at, expires_at)
--   jobs(id, target_id, tool, status, started_at, finished_at, error)
--   findings(id, target_id, type, value, source, first_seen, last_seen,
--            confidence, severity, status)
--   audit_log(id, user_id, action, target_id, at)
--
-- Plus supporting Phase 2 tables for verification challenges & hashed sessions.
-- Never stores home addresses, family details, location history, or leaked passwords.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS targets (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('domain', 'email', 'username')),
  value TEXT NOT NULL,
  -- For usernames, proof of control is scoped strictly to one platform.
  platform TEXT,
  verified_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT targets_username_requires_platform CHECK (
    (type = 'username' AND platform IS NOT NULL AND length(trim(platform)) > 0)
    OR (type IN ('domain', 'email') AND platform IS NULL)
  ),
  CONSTRAINT targets_expiry_after_verify CHECK (
    (verified_at IS NULL AND expires_at IS NULL)
    OR (verified_at IS NOT NULL AND expires_at IS NOT NULL AND expires_at > verified_at)
  )
);

CREATE TABLE IF NOT EXISTS verification_challenges (
  id UUID PRIMARY KEY,
  target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  method TEXT NOT NULL CHECK (method IN ('dns_txt', 'email_otp', 'profile_bio')),
  -- Always stored as a salted SHA-256 hash, never plaintext.
  token_hash TEXT NOT NULL,
  record_name TEXT,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS jobs (
  id UUID PRIMARY KEY,
  target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  tool TEXT NOT NULL CHECK (tool IN ('open_asm', 'user_scanner')),
  scan_mode TEXT NOT NULL CHECK (scan_mode IN ('discovery', 'vulnerability', 'identity')),
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
  id UUID PRIMARY KEY,
  target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  source TEXT NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  confidence TEXT NOT NULL CHECK (confidence IN ('verified', 'high', 'medium', 'low', 'unconfirmed', 'unknown')),
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  status TEXT NOT NULL CHECK (status IN ('open', 'accepted', 'fixed', 'unknown', 'unconfirmed')),
  platform TEXT,
  -- Hard guardrail rejecting prohibited PII / breach categories at the DB level.
  CONSTRAINT findings_no_prohibited_pii CHECK (
    lower(type) NOT IN (
      'home_address',
      'residential_address',
      'family_detail',
      'family_member',
      'location_history',
      'gps_location',
      'leaked_password',
      'plaintext_password',
      'password_hash',
      'password'
    )
  )
);

-- Append-only audit trail. target_id uses ON DELETE SET NULL so deleting a
-- target preserves the audit log entry recording the deletion.
CREATE TABLE IF NOT EXISTS audit_log (
  id UUID PRIMARY KEY,
  user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  target_id UUID REFERENCES targets(id) ON DELETE SET NULL,
  detail TEXT,
  at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
