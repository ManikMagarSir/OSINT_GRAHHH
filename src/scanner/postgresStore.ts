import crypto from 'node:crypto';
import { Pool, type QueryResult, type QueryResultRow } from 'pg';
import type { ScanInputType } from '../shared/detect';
import {
  findingIdentity,
  type AiConfigRecord,
  type AiToolTraceEntry,
  type CaseListItem,
  type CaseRecord,
  type FindingMetadata,
  type InstantFindingCandidate,
  type ScanAiRunRecord,
  type ScanMode,
  type ScanRecord,
  type ScanStore,
  type StoredFinding,
} from './store';
import type { FindingConfidence, FindingSeverity, FindingStatus, ScanSummary } from './types';

export interface PgClientLike {
  query<R extends QueryResultRow = Record<string, unknown>>(
    text: string,
    params?: readonly unknown[],
  ): Promise<QueryResult<R>>;
  release(): void;
}

export interface PgPoolLike {
  query<R extends QueryResultRow = Record<string, unknown>>(
    text: string,
    params?: readonly unknown[],
  ): Promise<QueryResult<R>>;
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

const POSTGRES_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    root_target TEXT NOT NULL,
    root_type TEXT NOT NULL CHECK (root_type IN ('domain', 'email', 'username', 'phone', 'ip')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases (updated_at DESC);

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    case_id TEXT REFERENCES cases(id) ON DELETE SET NULL,
    input_value TEXT NOT NULL,
    input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone', 'ip')),
    mode TEXT NOT NULL DEFAULT 'passive',
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    summary_json TEXT,
    error TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT
  );

  ALTER TABLE scans ADD COLUMN IF NOT EXISTS case_id TEXT REFERENCES cases(id) ON DELETE SET NULL;
  ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_input_type_check;
  ALTER TABLE scans ADD CONSTRAINT scans_input_type_check CHECK (input_type IN ('domain', 'email', 'username', 'phone', 'ip'));

  CREATE INDEX IF NOT EXISTS idx_scans_input ON scans (input_type, input_value, started_at DESC);
  CREATE INDEX IF NOT EXISTS idx_scans_started ON scans (started_at DESC);
  CREATE INDEX IF NOT EXISTS idx_scans_case ON scans (case_id, started_at ASC);

  CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    input_value TEXT NOT NULL,
    input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone', 'ip')),
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    platform TEXT,
    url TEXT,
    image_url TEXT,
    metadata_json TEXT,
    evidence TEXT,
    fix_step TEXT,
    risk_note TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_input_type_check;
  ALTER TABLE findings ADD CONSTRAINT findings_input_type_check CHECK (input_type IN ('domain', 'email', 'username', 'phone', 'ip'));

  CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);
  CREATE INDEX IF NOT EXISTS idx_findings_input ON findings (input_type, input_value);

  CREATE TABLE IF NOT EXISTS ai_config (
    id TEXT PRIMARY KEY CHECK (id = 'default'),
    base_url TEXT NOT NULL,
    model TEXT NOT NULL,
    api_key TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS scan_ai_runs (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    model TEXT NOT NULL,
    base_url TEXT NOT NULL,
    summary TEXT NOT NULL,
    tool_calls_json TEXT NOT NULL,
    steps INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );
`;

export class PostgresScanStore implements ScanStore {
  readonly backend = 'postgres' as const;
  private readonly pool: PgPoolLike;
  private initialized = false;

  constructor(
    connectionStringOrPool: string | PgPoolLike = process.env.DATABASE_URL?.trim() || '',
    private readonly connectRetries = 10,
    private readonly retryDelayMs = 1000,
  ) {
    if (typeof connectionStringOrPool === 'string') {
      if (!connectionStringOrPool) {
        throw new Error('DATABASE_URL is required for PostgresScanStore.');
      }
      this.pool = new Pool({
        connectionString: connectionStringOrPool,
        max: 10,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 5000,
      });
    } else {
      this.pool = connectionStringOrPool;
    }
  }

  async init(): Promise<void> {
    if (this.initialized) return;
    let lastErr: unknown;
    const attempts = Math.max(1, this.connectRetries);
    for (let attempt = 1; attempt <= attempts; attempt += 1) {
      try {
        await this.pool.query(POSTGRES_SCHEMA_SQL);
        this.initialized = true;
        return;
      } catch (err) {
        lastErr = err;
        if (attempt < attempts) {
          await new Promise((resolve) => setTimeout(resolve, this.retryDelayMs));
        }
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('Failed to initialize PostgreSQL schema.');
  }

  private parseMetadata(raw: unknown): FindingMetadata | null {
    if (typeof raw !== 'string' || !raw.trim()) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? (parsed as FindingMetadata) : null;
    } catch {
      return null;
    }
  }

  private mapCase(row: Record<string, unknown>): CaseRecord {
    return {
      id: String(row.id),
      title: String(row.title),
      rootTarget: String(row.root_target),
      rootType: String(row.root_type) as ScanInputType,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  private mapScan(row: Record<string, unknown>): ScanRecord {
    return {
      id: String(row.id),
      caseId: row.case_id ? String(row.case_id) : null,
      inputValue: String(row.input_value),
      inputType: String(row.input_type) as ScanInputType,
      mode: String(row.mode ?? 'passive') === 'ai' ? 'ai' : 'passive',
      status: String(row.status) as ScanRecord['status'],
      summary: row.summary_json ? (JSON.parse(String(row.summary_json)) as ScanSummary) : null,
      error: row.error ? String(row.error) : null,
      startedAt: String(row.started_at),
      finishedAt: row.finished_at ? String(row.finished_at) : null,
    };
  }

  private mapFinding(row: Record<string, unknown>): StoredFinding {
    return {
      id: String(row.id),
      scanId: String(row.scan_id),
      inputValue: String(row.input_value),
      inputType: String(row.input_type) as ScanInputType,
      type: String(row.type),
      value: String(row.value),
      source: String(row.source),
      confidence: String(row.confidence) as FindingConfidence,
      severity: String(row.severity) as FindingSeverity,
      status: String(row.status) as FindingStatus,
      platform: row.platform ? String(row.platform) : null,
      url: row.url ? String(row.url) : null,
      imageUrl: row.image_url ? String(row.image_url) : null,
      metadata: this.parseMetadata(row.metadata_json),
      evidence: row.evidence ? String(row.evidence) : null,
      fixStep: row.fix_step ? String(row.fix_step) : null,
      riskNote: row.risk_note ? String(row.risk_note) : null,
      firstSeen: String(row.first_seen),
      lastSeen: String(row.last_seen),
      updatedAt: String(row.updated_at),
    };
  }

  async createCase(
    title: string,
    rootTarget: string,
    rootType: ScanInputType,
    now: Date = new Date(),
  ): Promise<CaseRecord> {
    const id = crypto.randomUUID();
    const ts = now.toISOString();
    const cleanTitle = title.trim().slice(0, 120) || rootTarget;
    await this.pool.query(
      `INSERT INTO cases (id, title, root_target, root_type, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, cleanTitle, rootTarget, rootType, ts, ts],
    );
    return {
      id,
      title: cleanTitle,
      rootTarget,
      rootType,
      createdAt: ts,
      updatedAt: ts,
    };
  }

  async listCases(limit = 40): Promise<CaseListItem[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 100);
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT c.*,
              COUNT(s.id) AS scan_count,
              COUNT(DISTINCT CASE WHEN s.id IS NOT NULL THEN s.input_type || ':' || s.input_value END) AS target_count
       FROM cases c
       LEFT JOIN scans s ON s.case_id = c.id
       GROUP BY c.id
       ORDER BY c.updated_at DESC
       LIMIT $1`,
      [safeLimit],
    );
    return res.rows.map((r) => ({
      ...this.mapCase(r),
      scanCount: Number(r.scan_count ?? 0),
      targetCount: Number(r.target_count ?? 0),
    }));
  }

  async getCase(caseId: string): Promise<{
    caseRecord: CaseRecord;
    scans: ScanRecord[];
    findings: StoredFinding[];
    aiRuns: ScanAiRunRecord[];
  } | null> {
    const caseRes = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM cases WHERE id = $1`,
      [caseId],
    );
    const caseRow = caseRes.rows[0];
    if (!caseRow) return null;

    const scansRes = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM scans WHERE case_id = $1 ORDER BY started_at ASC`,
      [caseId],
    );
    const findingsRes = await this.pool.query<Record<string, unknown>>(
      `SELECT f.* FROM findings f
       INNER JOIN scans s ON s.id = f.scan_id
       WHERE s.case_id = $1
       ORDER BY f.last_seen DESC`,
      [caseId],
    );
    const aiRes = await this.pool.query<Record<string, unknown>>(
      `SELECT ar.* FROM scan_ai_runs ar
       INNER JOIN scans s ON s.id = ar.scan_id
       WHERE s.case_id = $1
       ORDER BY ar.created_at ASC`,
      [caseId],
    );

    return {
      caseRecord: this.mapCase(caseRow),
      scans: scansRes.rows.map((r) => this.mapScan(r)),
      findings: findingsRes.rows.map((r) => this.mapFinding(r)),
      aiRuns: aiRes.rows.map((row) => ({
        scanId: String(row.scan_id),
        model: String(row.model),
        baseUrl: String(row.base_url),
        summary: String(row.summary),
        toolTrace: JSON.parse(String(row.tool_calls_json)) as AiToolTraceEntry[],
        steps: Number(row.steps),
        createdAt: String(row.created_at),
      })),
    };
  }

  async deleteCase(caseId: string): Promise<boolean> {
    const res = await this.pool.query(`DELETE FROM cases WHERE id = $1`, [caseId]);
    return (res.rowCount ?? 0) > 0;
  }

  async createScan(
    inputType: ScanInputType,
    inputValue: string,
    now: Date = new Date(),
    mode: ScanMode = 'passive',
    caseId: string | null = null,
  ): Promise<ScanRecord> {
    const id = crypto.randomUUID();
    const ts = now.toISOString();
    await this.pool.query(
      `INSERT INTO scans (id, case_id, input_value, input_type, mode, status, started_at)
       VALUES ($1, $2, $3, $4, $5, 'running', $6)`,
      [id, caseId, inputValue, inputType, mode, ts],
    );
    return {
      id,
      caseId,
      inputValue,
      inputType,
      mode,
      status: 'running',
      summary: null,
      error: null,
      startedAt: ts,
      finishedAt: null,
    };
  }

  async completeScan(
    scanId: string,
    inputType: ScanInputType,
    inputValue: string,
    candidates: InstantFindingCandidate[],
    now: Date = new Date(),
  ): Promise<{ scan: ScanRecord; findings: StoredFinding[]; summary: ScanSummary }> {
    const ts = now.toISOString();

    const prevScanRes = await this.pool.query<{ id: string }>(
      `SELECT id FROM scans
       WHERE input_type = $1 AND input_value = $2 AND status = 'completed' AND id != $3
       ORDER BY started_at DESC
       LIMIT 1`,
      [inputType, inputValue, scanId],
    );

    const prevFindingsMap = new Map<string, StoredFinding>();
    const prevScanId = prevScanRes.rows[0]?.id;
    if (prevScanId) {
      const prevRows = await this.pool.query<Record<string, unknown>>(
        `SELECT * FROM findings WHERE scan_id = $1`,
        [prevScanId],
      );
      for (const row of prevRows.rows) {
        const mapped = this.mapFinding(row);
        prevFindingsMap.set(findingIdentity(mapped.type, mapped.value, mapped.platform), mapped);
      }
    }

    let newCount = 0;
    let persistedCount = 0;
    const seenKeys = new Set<string>();
    const insertedFindings: StoredFinding[] = [];

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');

      for (const c of candidates) {
        const key = findingIdentity(c.type, c.value, c.platform);
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);

        const prev = prevFindingsMap.get(key);
        const id = crypto.randomUUID();
        const firstSeen = prev ? prev.firstSeen : ts;
        const status: FindingStatus = prev?.status === 'accepted' ? 'accepted' : c.status;
        const riskNote = prev?.riskNote ?? null;

        if (prev) {
          persistedCount += 1;
        } else {
          newCount += 1;
        }

        const imageUrl = c.imageUrl ?? null;
        const metadata = c.metadata ?? null;

        await client.query(
          `INSERT INTO findings (
             id, scan_id, input_value, input_type, type, value, source,
             confidence, severity, status, platform, url, image_url, metadata_json,
             evidence, fix_step, risk_note,
             first_seen, last_seen, updated_at
           ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
          [
            id,
            scanId,
            inputValue,
            inputType,
            c.type,
            c.value,
            c.source,
            c.confidence,
            c.severity,
            status,
            c.platform ?? null,
            c.url ?? null,
            imageUrl,
            metadata ? JSON.stringify(metadata) : null,
            c.evidence ?? null,
            c.fixStep ?? null,
            riskNote,
            firstSeen,
            ts,
            ts,
          ],
        );

        insertedFindings.push({
          id,
          scanId,
          inputValue,
          inputType,
          type: c.type,
          value: c.value,
          source: c.source,
          confidence: c.confidence,
          severity: c.severity,
          status,
          platform: c.platform ?? null,
          url: c.url ?? null,
          imageUrl,
          metadata,
          evidence: c.evidence ?? null,
          fixStep: c.fixStep ?? null,
          riskNote,
          firstSeen,
          lastSeen: ts,
          updatedAt: ts,
        });
      }

      let resolvedCount = 0;
      for (const [key, prev] of prevFindingsMap.entries()) {
        if (!seenKeys.has(key) && prev.status === 'open') {
          resolvedCount += 1;
        }
      }

      const summary: ScanSummary = {
        totalCount: insertedFindings.length,
        newCount,
        persistedCount,
        resolvedCount,
      };

      const updatedScanRes = await client.query<Record<string, unknown>>(
        `UPDATE scans
         SET status = 'completed', summary_json = $1, finished_at = $2
         WHERE id = $3
         RETURNING *`,
        [JSON.stringify(summary), ts, scanId],
      );

      const scanRow = updatedScanRes.rows[0];
      if (!scanRow) {
        throw new Error(`Scan ${scanId} disappeared during completion.`);
      }

      if (scanRow.case_id) {
        await client.query(`UPDATE cases SET updated_at = $1 WHERE id = $2`, [ts, String(scanRow.case_id)]);
      }

      await client.query('COMMIT');

      return {
        scan: this.mapScan(scanRow),
        findings: insertedFindings,
        summary,
      };
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async failScan(
    scanId: string,
    errorMessage: string,
    now: Date = new Date(),
  ): Promise<ScanRecord | null> {
    const ts = now.toISOString();
    const res = await this.pool.query<Record<string, unknown>>(
      `UPDATE scans
       SET status = 'failed', error = $1, finished_at = $2
       WHERE id = $3
       RETURNING *`,
      [errorMessage.slice(0, 500), ts, scanId],
    );
    return res.rows[0] ? this.mapScan(res.rows[0]) : null;
  }

  async listScans(limit = 50): Promise<ScanRecord[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 200);
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM scans ORDER BY started_at DESC LIMIT $1`,
      [safeLimit],
    );
    return res.rows.map((r) => this.mapScan(r));
  }

  async getScan(scanId: string): Promise<{ scan: ScanRecord; findings: StoredFinding[] } | null> {
    const scanRes = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM scans WHERE id = $1`,
      [scanId],
    );
    const scanRow = scanRes.rows[0];
    if (!scanRow) return null;

    const findingRes = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM findings WHERE scan_id = $1`,
      [scanId],
    );
    return {
      scan: this.mapScan(scanRow),
      findings: findingRes.rows.map((r) => this.mapFinding(r)),
    };
  }

  async deleteScan(scanId: string): Promise<boolean> {
    const res = await this.pool.query(`DELETE FROM scans WHERE id = $1`, [scanId]);
    return (res.rowCount ?? 0) > 0;
  }

  async updateFindingTriage(
    findingId: string,
    status: FindingStatus,
    riskNote: string | null,
    now: Date = new Date(),
  ): Promise<StoredFinding | null> {
    const ts = now.toISOString();
    const res = await this.pool.query<Record<string, unknown>>(
      `UPDATE findings
       SET status = $1, risk_note = $2, updated_at = $3
       WHERE id = $4
       RETURNING *`,
      [status, riskNote, ts, findingId],
    );
    return res.rows[0] ? this.mapFinding(res.rows[0]) : null;
  }

  async getAiConfig(): Promise<AiConfigRecord | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT base_url, model, api_key, updated_at FROM ai_config WHERE id = 'default'`,
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      baseUrl: String(row.base_url),
      model: String(row.model),
      apiKey: String(row.api_key),
      updatedAt: String(row.updated_at),
    };
  }

  async saveAiConfig(
    baseUrl: string,
    model: string,
    apiKey: string,
    now: Date = new Date(),
  ): Promise<AiConfigRecord> {
    const ts = now.toISOString();
    await this.pool.query(
      `INSERT INTO ai_config (id, base_url, model, api_key, updated_at)
       VALUES ('default', $1, $2, $3, $4)
       ON CONFLICT (id) DO UPDATE SET
         base_url = EXCLUDED.base_url,
         model = EXCLUDED.model,
         api_key = EXCLUDED.api_key,
         updated_at = EXCLUDED.updated_at`,
      [baseUrl, model, apiKey, ts],
    );
    return { baseUrl, model, apiKey, updatedAt: ts };
  }

  async deleteAiConfig(): Promise<boolean> {
    const res = await this.pool.query(`DELETE FROM ai_config WHERE id = 'default'`);
    return (res.rowCount ?? 0) > 0;
  }

  async saveScanAiRun(
    run: Omit<ScanAiRunRecord, 'createdAt'>,
    now: Date = new Date(),
  ): Promise<ScanAiRunRecord> {
    const ts = now.toISOString();
    await this.pool.query(
      `INSERT INTO scan_ai_runs (scan_id, model, base_url, summary, tool_calls_json, steps, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (scan_id) DO UPDATE SET
         model = EXCLUDED.model,
         base_url = EXCLUDED.base_url,
         summary = EXCLUDED.summary,
         tool_calls_json = EXCLUDED.tool_calls_json,
         steps = EXCLUDED.steps,
         created_at = EXCLUDED.created_at`,
      [
        run.scanId,
        run.model,
        run.baseUrl,
        run.summary,
        JSON.stringify(run.toolTrace),
        run.steps,
        ts,
      ],
    );
    return { ...run, createdAt: ts };
  }

  async getScanAiRun(scanId: string): Promise<ScanAiRunRecord | null> {
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT * FROM scan_ai_runs WHERE scan_id = $1`,
      [scanId],
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      scanId: String(row.scan_id),
      model: String(row.model),
      baseUrl: String(row.base_url),
      summary: String(row.summary),
      toolTrace: JSON.parse(String(row.tool_calls_json)) as AiToolTraceEntry[],
      steps: Number(row.steps),
      createdAt: String(row.created_at),
    };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
