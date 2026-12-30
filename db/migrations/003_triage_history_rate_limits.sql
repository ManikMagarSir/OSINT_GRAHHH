-- =============================================================================
-- Exposure Audit Tool — Triage, Scan History & DB-Backed Rate Limits
-- =============================================================================

ALTER TABLE findings
  ADD COLUMN IF NOT EXISTS risk_note TEXT,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ADD COLUMN IF NOT EXISTS last_job_id UUID REFERENCES jobs(id) ON DELETE SET NULL;

ALTER TABLE jobs
  ADD COLUMN IF NOT EXISTS summary_json JSONB;

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_tool_check;
ALTER TABLE jobs
  ADD CONSTRAINT jobs_tool_check CHECK (tool IN ('gateway_passive', 'open_asm', 'user_scanner'));

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL CHECK (count >= 0),
  reset_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at
  ON rate_limits (reset_at);

CREATE INDEX IF NOT EXISTS idx_findings_target_type_value
  ON findings (target_id, type, value);
