-- =============================================================================
-- Exposure Audit Tool — Indexes & Uniqueness Constraints (Phase 2)
-- =============================================================================

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower
  ON users (lower(email));

CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_owner_type_value_platform
  ON targets (owner_id, type, lower(value), COALESCE(lower(platform), ''));

CREATE INDEX IF NOT EXISTS idx_targets_owner_id
  ON targets (owner_id);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id
  ON sessions (user_id);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
  ON sessions (expires_at);

CREATE INDEX IF NOT EXISTS idx_challenges_target_active
  ON verification_challenges (target_id, expires_at)
  WHERE consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_jobs_target_id
  ON jobs (target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_findings_target_id
  ON findings (target_id, severity, status);

CREATE INDEX IF NOT EXISTS idx_audit_log_user_at
  ON audit_log (user_id, at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_target_at
  ON audit_log (target_id, at DESC);
