import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { ScanInputType } from '../shared/detect';
import {
  findingIdentity,
  type AiConfigRecord,
  type AiToolTraceEntry,
  type FindingMetadata,
  type InstantFindingCandidate,
  type ScanAiRunRecord,
  type ScanMode,
  type ScanRecord,
  type ScanStore,
  type StoredFinding,
} from './store';
import type { FindingConfidence, FindingSeverity, FindingStatus, ScanSummary } from './types';

export type {
  AiConfigRecord,
  AiToolTraceEntry,
  FindingMetadata,
  InstantFindingCandidate,
  ScanAiRunRecord,
  ScanMode,
  ScanRecord,
  ScanStore,
  StoredFinding,
};

export class SqliteScanStore implements ScanStore {
  readonly backend = 'sqlite' as const;
  private readonly db: DatabaseSync;

  constructor(dbPath: string = process.env.SQLITE_PATH?.trim() || path.resolve('.data/exposure-audit.sqlite')) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  init(): void {
    // Schema initialization completes synchronously in constructor.
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        input_value TEXT NOT NULL,
        input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone')),
        mode TEXT NOT NULL DEFAULT 'passive',
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
        summary_json TEXT,
        error TEXT,
        started_at TEXT NOT NULL,
        finished_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_scans_input ON scans (input_type, input_value, started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_scans_started ON scans (started_at DESC);

      CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        input_value TEXT NOT NULL,
        input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone')),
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
    `);

    this.ensureColumn('scans', 'mode', `TEXT NOT NULL DEFAULT 'passive'`);
    this.ensureColumn('findings', 'image_url', 'TEXT');
    this.ensureColumn('findings', 'metadata_json', 'TEXT');
    this.ensureColumn('findings', 'evidence', 'TEXT');
    this.ensureColumn('findings', 'fix_step', 'TEXT');
    this.ensurePhoneInputTypeConstraint();
  }

  private ensurePhoneInputTypeConstraint(): void {
    const scanTbl = this.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scans'`)
      .get() as { sql?: string } | undefined;
    const findTbl = this.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'findings'`)
      .get() as { sql?: string } | undefined;
    if (scanTbl?.sql?.includes("'phone'") && findTbl?.sql?.includes("'phone'")) {
      return;
    }

    this.db.exec('PRAGMA foreign_keys = OFF;');
    this.db.exec('BEGIN');
    try {
      if (scanTbl?.sql && !scanTbl.sql.includes("'phone'")) {
        this.db.exec(`
          CREATE TABLE scans_new (
            id TEXT PRIMARY KEY,
            input_value TEXT NOT NULL,
            input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone')),
            mode TEXT NOT NULL DEFAULT 'passive',
            status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
            summary_json TEXT,
            error TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT
          );
          INSERT INTO scans_new (id, input_value, input_type, mode, status, summary_json, error, started_at, finished_at)
          SELECT id, input_value, input_type, COALESCE(mode, 'passive'), status, summary_json, error, started_at, finished_at FROM scans;
          DROP TABLE scans;
          ALTER TABLE scans_new RENAME TO scans;
          CREATE INDEX IF NOT EXISTS idx_scans_input ON scans (input_type, input_value, started_at DESC);
          CREATE INDEX IF NOT EXISTS idx_scans_started ON scans (started_at DESC);
        `);
      }

      if (findTbl?.sql && !findTbl.sql.includes("'phone'")) {
        this.db.exec(`
          CREATE TABLE findings_new (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            input_value TEXT NOT NULL,
            input_type TEXT NOT NULL CHECK (input_type IN ('domain', 'email', 'username', 'phone')),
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
          INSERT INTO findings_new (
            id, scan_id, input_value, input_type, type, value, source, confidence, severity,
            status, platform, url, image_url, metadata_json, evidence, fix_step, risk_note,
            first_seen, last_seen, updated_at
          )
          SELECT
            id, scan_id, input_value, input_type, type, value, source, confidence, severity,
            status, platform, url, image_url, metadata_json, evidence, fix_step, risk_note,
            first_seen, last_seen, updated_at
          FROM findings;
          DROP TABLE findings;
          ALTER TABLE findings_new RENAME TO findings;
          CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);
          CREATE INDEX IF NOT EXISTS idx_findings_input ON findings (input_type, input_value);
        `);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    } finally {
      this.db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  private ensureColumn(table: 'scans' | 'findings', column: string, definition: string): void {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name?: string }>;
    if (!cols.some((c) => c.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`);
    }
  }

  private mapScan(row: Record<string, unknown>): ScanRecord {
    return {
      id: String(row.id),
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

  private parseMetadata(raw: unknown): FindingMetadata | null {
    if (typeof raw !== 'string' || !raw.trim()) return null;
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? (parsed as FindingMetadata) : null;
    } catch {
      return null;
    }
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

  createScan(
    inputType: ScanInputType,
    inputValue: string,
    now: Date = new Date(),
    mode: ScanMode = 'passive',
  ): ScanRecord {
    const id = crypto.randomUUID();
    const ts = now.toISOString();
    this.db
      .prepare(
        `INSERT INTO scans (id, input_value, input_type, mode, status, started_at)
         VALUES (?, ?, ?, ?, 'running', ?)`,
      )
      .run(id, inputValue, inputType, mode, ts);
    return {
      id,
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

  /**
   * Persist findings for a completed scan, calculating diff counts against the
   * immediately previous completed scan for the same (input_type, input_value).
   * Preserves manual 'accepted' triage status and risk notes across rescans.
   */
  completeScan(
    scanId: string,
    inputType: ScanInputType,
    inputValue: string,
    candidates: InstantFindingCandidate[],
    now: Date = new Date(),
  ): { scan: ScanRecord; findings: StoredFinding[]; summary: ScanSummary } {
    const ts = now.toISOString();

    const prevScanRow = this.db
      .prepare(
        `SELECT id FROM scans
         WHERE input_type = ? AND input_value = ? AND status = 'completed' AND id != ?
         ORDER BY started_at DESC
         LIMIT 1`,
      )
      .get(inputType, inputValue, scanId) as { id?: string } | undefined;

    const prevFindingsMap = new Map<string, StoredFinding>();
    if (prevScanRow?.id) {
      const prevRows = this.db
        .prepare(`SELECT * FROM findings WHERE scan_id = ?`)
        .all(prevScanRow.id) as Array<Record<string, unknown>>;
      for (const row of prevRows) {
        const mapped = this.mapFinding(row);
        prevFindingsMap.set(findingIdentity(mapped.type, mapped.value, mapped.platform), mapped);
      }
    }

    const insertStmt = this.db.prepare(
      `INSERT INTO findings (
         id, scan_id, input_value, input_type, type, value, source,
         confidence, severity, status, platform, url, image_url, metadata_json,
         evidence, fix_step, risk_note,
         first_seen, last_seen, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    let newCount = 0;
    let persistedCount = 0;
    const seenKeys = new Set<string>();
    const insertedFindings: StoredFinding[] = [];

    this.db.exec('BEGIN');
    try {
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
        insertStmt.run(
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

      // Count previously open findings that are no longer reported.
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

      this.db
        .prepare(
          `UPDATE scans
           SET status = 'completed', summary_json = ?, finished_at = ?
           WHERE id = ?`,
        )
        .run(JSON.stringify(summary), ts, scanId);

      this.db.exec('COMMIT');

      const updatedScanRow = this.db
        .prepare(`SELECT * FROM scans WHERE id = ?`)
        .get(scanId) as Record<string, unknown>;

      return {
        scan: this.mapScan(updatedScanRow),
        findings: insertedFindings,
        summary,
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  failScan(scanId: string, errorMessage: string, now: Date = new Date()): ScanRecord | null {
    const ts = now.toISOString();
    this.db
      .prepare(`UPDATE scans SET status = 'failed', error = ?, finished_at = ? WHERE id = ?`)
      .run(errorMessage.slice(0, 500), ts, scanId);
    const row = this.db.prepare(`SELECT * FROM scans WHERE id = ?`).get(scanId) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapScan(row) : null;
  }

  listScans(limit = 50): ScanRecord[] {
    const safeLimit = Math.min(Math.max(limit, 1), 200);
    const rows = this.db
      .prepare(`SELECT * FROM scans ORDER BY started_at DESC LIMIT ?`)
      .all(safeLimit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapScan(r));
  }

  getScan(scanId: string): { scan: ScanRecord; findings: StoredFinding[] } | null {
    const scanRow = this.db.prepare(`SELECT * FROM scans WHERE id = ?`).get(scanId) as
      | Record<string, unknown>
      | undefined;
    if (!scanRow) return null;
    const findingRows = this.db
      .prepare(`SELECT * FROM findings WHERE scan_id = ?`)
      .all(scanId) as Array<Record<string, unknown>>;
    return {
      scan: this.mapScan(scanRow),
      findings: findingRows.map((r) => this.mapFinding(r)),
    };
  }

  deleteScan(scanId: string): boolean {
    const result = this.db.prepare(`DELETE FROM scans WHERE id = ?`).run(scanId);
    return Number(result.changes) > 0;
  }

  updateFindingTriage(
    findingId: string,
    status: FindingStatus,
    riskNote: string | null,
    now: Date = new Date(),
  ): StoredFinding | null {
    const ts = now.toISOString();
    const res = this.db
      .prepare(`UPDATE findings SET status = ?, risk_note = ?, updated_at = ? WHERE id = ?`)
      .run(status, riskNote, ts, findingId);
    if (Number(res.changes) === 0) return null;
    const row = this.db.prepare(`SELECT * FROM findings WHERE id = ?`).get(findingId) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapFinding(row) : null;
  }

  getAiConfig(): AiConfigRecord | null {
    const row = this.db
      .prepare(`SELECT base_url, model, api_key, updated_at FROM ai_config WHERE id = 'default'`)
      .get() as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      baseUrl: String(row.base_url),
      model: String(row.model),
      apiKey: String(row.api_key),
      updatedAt: String(row.updated_at),
    };
  }

  saveAiConfig(baseUrl: string, model: string, apiKey: string, now: Date = new Date()): AiConfigRecord {
    const ts = now.toISOString();
    this.db
      .prepare(
        `INSERT INTO ai_config (id, base_url, model, api_key, updated_at)
         VALUES ('default', ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           base_url = excluded.base_url,
           model = excluded.model,
           api_key = excluded.api_key,
           updated_at = excluded.updated_at`,
      )
      .run(baseUrl, model, apiKey, ts);
    return { baseUrl, model, apiKey, updatedAt: ts };
  }

  deleteAiConfig(): boolean {
    const res = this.db.prepare(`DELETE FROM ai_config WHERE id = 'default'`).run();
    return Number(res.changes) > 0;
  }

  saveScanAiRun(run: Omit<ScanAiRunRecord, 'createdAt'>, now: Date = new Date()): ScanAiRunRecord {
    const ts = now.toISOString();
    this.db
      .prepare(
        `INSERT INTO scan_ai_runs (scan_id, model, base_url, summary, tool_calls_json, steps, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(scan_id) DO UPDATE SET
           model = excluded.model,
           base_url = excluded.base_url,
           summary = excluded.summary,
           tool_calls_json = excluded.tool_calls_json,
           steps = excluded.steps,
           created_at = excluded.created_at`,
      )
      .run(
        run.scanId,
        run.model,
        run.baseUrl,
        run.summary,
        JSON.stringify(run.toolTrace),
        run.steps,
        ts,
      );
    return { ...run, createdAt: ts };
  }

  getScanAiRun(scanId: string): ScanAiRunRecord | null {
    const row = this.db.prepare(`SELECT * FROM scan_ai_runs WHERE scan_id = ?`).get(scanId) as
      | Record<string, unknown>
      | undefined;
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

  close(): void {
    this.db.close();
  }
}
