import type { ScanInputType } from '../shared/detect';
import type { FindingConfidence, FindingSeverity, FindingStatus, ScanSummary } from './types';

export interface FindingMetadata {
  displayName?: string | null;
  bio?: string | null;
  location?: string | null;
  company?: string | null;
  website?: string | null;
  joinedAt?: string | null;
  pageTitle?: string | null;
  pageDescription?: string | null;
  faviconUrl?: string | null;
  stats?: Array<{ label: string; value: string | number }>;
  links?: Array<{ label: string; url: string }>;
  emails?: string[];
  repos?: Array<{
    name: string;
    description?: string | null;
    language?: string | null;
    stars?: number;
    url?: string | null;
  }>;
}

export interface InstantFindingCandidate {
  type: string;
  value: string;
  source: string;
  confidence: FindingConfidence;
  severity: FindingSeverity;
  status: FindingStatus;
  platform: string | null;
  url?: string | null;
  imageUrl?: string | null;
  metadata?: FindingMetadata | null;
  evidence?: string | null;
  fixStep?: string | null;
}

export type ScanMode = 'passive' | 'ai';

export interface CaseRecord {
  id: string;
  title: string;
  rootTarget: string;
  rootType: ScanInputType;
  createdAt: string;
  updatedAt: string;
}

export interface CaseListItem extends CaseRecord {
  scanCount: number;
  targetCount: number;
}

export interface ScanRecord {
  id: string;
  caseId: string | null;
  inputValue: string;
  inputType: ScanInputType;
  mode: ScanMode;
  status: 'running' | 'completed' | 'failed';
  summary: ScanSummary | null;
  error: string | null;
  startedAt: string;
  finishedAt: string | null;
}

export interface AiConfigRecord {
  baseUrl: string;
  model: string;
  apiKey: string;
  updatedAt: string;
}

export interface AiToolTraceEntry {
  step: number;
  tool: string;
  args: Record<string, unknown>;
  ok: boolean;
  summary: string;
  durationMs: number;
  resultPreview: string;
}

export interface ScanAiRunRecord {
  scanId: string;
  model: string;
  baseUrl: string;
  summary: string;
  toolTrace: AiToolTraceEntry[];
  steps: number;
  createdAt: string;
}

export interface StoredFinding {
  id: string;
  scanId: string;
  inputValue: string;
  inputType: ScanInputType;
  type: string;
  value: string;
  source: string;
  confidence: FindingConfidence;
  severity: FindingSeverity;
  status: FindingStatus;
  platform: string | null;
  url: string | null;
  imageUrl: string | null;
  metadata: FindingMetadata | null;
  evidence: string | null;
  fixStep: string | null;
  riskNote: string | null;
  firstSeen: string;
  lastSeen: string;
  updatedAt: string;
}

export type MaybePromise<T> = T | Promise<T>;

export interface ScanStore {
  readonly backend: 'sqlite' | 'postgres';
  init(): MaybePromise<void>;
  createCase(
    title: string,
    rootTarget: string,
    rootType: ScanInputType,
    now?: Date,
  ): MaybePromise<CaseRecord>;
  listCases(limit?: number): MaybePromise<CaseListItem[]>;
  getCase(caseId: string): MaybePromise<{
    caseRecord: CaseRecord;
    scans: ScanRecord[];
    findings: StoredFinding[];
    aiRuns: ScanAiRunRecord[];
  } | null>;
  deleteCase(caseId: string): MaybePromise<boolean>;
  createScan(
    inputType: ScanInputType,
    inputValue: string,
    now?: Date,
    mode?: ScanMode,
    caseId?: string | null,
  ): MaybePromise<ScanRecord>;
  completeScan(
    scanId: string,
    inputType: ScanInputType,
    inputValue: string,
    candidates: InstantFindingCandidate[],
    now?: Date,
  ): MaybePromise<{ scan: ScanRecord; findings: StoredFinding[]; summary: ScanSummary }>;
  failScan(scanId: string, errorMessage: string, now?: Date): MaybePromise<ScanRecord | null>;
  listScans(limit?: number): MaybePromise<ScanRecord[]>;
  getScan(scanId: string): MaybePromise<{ scan: ScanRecord; findings: StoredFinding[] } | null>;
  deleteScan(scanId: string): MaybePromise<boolean>;
  updateFindingTriage(
    findingId: string,
    status: FindingStatus,
    riskNote: string | null,
    now?: Date,
  ): MaybePromise<StoredFinding | null>;
  getAiConfig(): MaybePromise<AiConfigRecord | null>;
  saveAiConfig(
    baseUrl: string,
    model: string,
    apiKey: string,
    now?: Date,
  ): MaybePromise<AiConfigRecord>;
  deleteAiConfig(): MaybePromise<boolean>;
  saveScanAiRun(
    run: Omit<ScanAiRunRecord, 'createdAt'>,
    now?: Date,
  ): MaybePromise<ScanAiRunRecord>;
  getScanAiRun(scanId: string): MaybePromise<ScanAiRunRecord | null>;
  close(): MaybePromise<void>;
}

export function findingIdentity(type: string, value: string, platform: string | null): string {
  return `${type.toLowerCase()}::${(platform ?? '').toLowerCase()}::${value.toLowerCase()}`;
}
