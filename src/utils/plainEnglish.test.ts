import test from 'node:test';
import assert from 'node:assert/strict';
import type { RankedScanFinding } from '../api';
import {
  describeFindingForHumans,
  friendlyStatusLabel,
  friendlyTargetTypeLabel,
  summarizeReportForHumans,
} from './plainEnglish';

function makeFinding(overrides: Partial<RankedScanFinding> = {}): RankedScanFinding {
  return {
    id: 'f-1',
    scanId: 's-1',
    inputValue: 'example.com',
    inputType: 'domain',
    type: 'domain_site_profile',
    value: 'Example Domain',
    source: 'http',
    confidence: 'high',
    severity: 'info',
    status: 'open',
    platform: 'website',
    url: 'https://example.com',
    imageUrl: null,
    metadata: null,
    evidence: null,
    riskNote: null,
    firstSeen: '2026-01-01T00:00:00.000Z',
    lastSeen: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    rank: 1,
    fixStep: 'Review homepage details.',
    ...overrides,
  };
}

test('describeFindingForHumans maps personal and technical finding types clearly', () => {
  const breach = describeFindingForHumans(
    makeFinding({ type: 'breach_record_exposed', severity: 'high', value: 'Collection1' }),
  );
  assert.equal(breach.title, 'Popped up in an old data leak');
  assert.equal(breach.category, 'Data Leaks');
  assert.equal(breach.urgencyLabel, 'Watch out');
  assert.equal(breach.urgencyTone, 'danger');
  assert.equal(breach.isTechSetting, false);

  const dmarc = describeFindingForHumans(
    makeFinding({ type: 'dmarc_missing', severity: 'medium', value: 'none' }),
  );
  assert.equal(dmarc.title, 'No fake-email blocking policy (DMARC)');
  assert.equal(dmarc.urgencyLabel, 'Worth a peek');
  assert.equal(dmarc.isTechSetting, true);
});

test('summarizeReportForHumans counts open actionable vs handled findings accurately', () => {
  const summary = summarizeReportForHumans([
    makeFinding({ id: '1', severity: 'critical', status: 'open' }),
    makeFinding({ id: '2', severity: 'medium', status: 'open' }),
    makeFinding({ id: '3', severity: 'high', status: 'fixed' }),
    makeFinding({ id: '4', severity: 'info', status: 'open' }),
  ]);

  assert.equal(summary.needsAttention, 1);
  assert.equal(summary.worthChecking, 1);
  assert.equal(summary.handled, 1);
  assert.equal(summary.goodToKnow, 1);
  assert.equal(summary.total, 4);
  assert.match(summary.headline, /1 important thing to check/i);
});

test('friendlyStatusLabel and friendlyTargetTypeLabel translate jargon cleanly', () => {
  assert.equal(friendlyStatusLabel('open'), 'To check');
  assert.equal(friendlyStatusLabel('accepted'), 'Looks fine to me');
  assert.equal(friendlyStatusLabel('fixed'), 'Sorted out');
  assert.equal(friendlyTargetTypeLabel('domain'), 'Website');
  assert.equal(friendlyTargetTypeLabel('username'), 'Username');
});
