export type FindingConfidence =
  | 'verified'
  | 'high'
  | 'medium'
  | 'low'
  | 'unconfirmed'
  | 'unknown';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingStatus = 'open' | 'accepted' | 'fixed' | 'unknown' | 'unconfirmed';

export interface ScanSummary {
  totalCount: number;
  newCount: number;
  persistedCount: number;
  resolvedCount: number;
}
