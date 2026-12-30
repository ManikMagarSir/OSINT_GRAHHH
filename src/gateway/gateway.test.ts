import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createGatewayApp } from './app';
import { assertPinsResolved, loadGatewayConfig, validatePins } from './config';
import { generateId, hashPassword, verifyPassword } from './crypto';
import { LocalFileGatewayStore } from './fileStore';
import { buildExposureGraph } from './graph';
import { analyzeDnsSnapshot, analyzeTlsSnapshot } from './passiveDomainAudit';
import { buildRankedReport, renderReportMarkdown } from './report';
import { MemoryGatewayStore } from './store';
import {
  assertFindingAllowed,
  isHostInDomainScope,
  validateAndNormalizeTarget,
} from './validation';
import { VERIFICATION_TTL_DAYS, VERIFICATION_TTL_MS, type VerificationProviders } from './verification';

const VALID_DIGEST = `sha256:${'a'.repeat(64)}`;
const VALID_SHA = 'b'.repeat(40);
const TEST_SETUP_TOKEN = 'test-one-time-setup-token-123456';

function validPinEnv(overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    POSTGRES_IMAGE_DIGEST: VALID_DIGEST,
    NODE_IMAGE_DIGEST: VALID_DIGEST,
    OPEN_ASM_IMAGE_DIGEST: VALID_DIGEST,
    OPEN_ASM_COMMIT_SHA: VALID_SHA,
    USER_SCANNER_COMMIT_SHA: VALID_SHA,
    DATABASE_URL: 'postgresql://gateway:secret@postgres:5432/exposure_audit',
    ...overrides,
  };
}

interface TestHarness {
  baseUrl: string;
  store: MemoryGatewayStore;
  setNow: (date: Date) => void;
  dnsRecords: Map<string, string[][]>;
  sentOtps: Array<{ to: string; code: string }>;
  bioMap: Map<string, string>;
  close: () => Promise<void>;
}

async function startTestGateway(options?: {
  enableEmail?: boolean;
  enableBio?: boolean;
  setupToken?: string | null;
}): Promise<TestHarness> {
  const store = new MemoryGatewayStore();
  let currentNow = new Date('2026-12-30T10:00:00.000Z');
  const dnsRecords = new Map<string, string[][]>();
  const sentOtps: Array<{ to: string; code: string }> = [];
  const bioMap = new Map<string, string>();

  const providers: VerificationProviders = {
    resolveTxt: async (hostname) => dnsRecords.get(hostname) ?? [],
    sendEmailOtp: options?.enableEmail
      ? async ({ to, code }) => {
          sentOtps.push({ to, code });
        }
      : undefined,
    fetchProfileBio: options?.enableBio
      ? async ({ platform, username }) => bioMap.get(`${platform}:${username}`) ?? null
      : undefined,
  };

  const app = createGatewayApp({
    store,
    hmacSecret: 'test-hmac-secret-do-not-use-in-prod',
    initialSetupToken: options?.setupToken === undefined ? TEST_SETUP_TOKEN : options.setupToken,
    verificationProviders: providers,
    passiveDomainAuditor: async (domain) => [
      {
        type: 'dmarc_missing',
        value: `_dmarc.${domain}`,
        source: 'gateway:passive_dns',
        confidence: 'verified',
        severity: 'high',
        status: 'open',
        platform: null,
      },
      {
        type: 'caa_missing',
        value: domain,
        source: 'gateway:passive_dns',
        confidence: 'verified',
        severity: 'low',
        status: 'open',
        platform: null,
      },
    ],
    now: () => currentNow,
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    store,
    setNow: (d) => {
      currentNow = d;
    },
    dnsRecords,
    sentOtps,
    bioMap,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function apiJson(
  baseUrl: string,
  method: string,
  path: string,
  options?: { token?: string; body?: unknown },
): Promise<{ status: number; data: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  if (options?.token) headers.Authorization = `Bearer ${options.token}`;
  if (options?.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  return { status: res.status, data };
}

test('pin checker fails when any PIN_REQUIRED placeholder remains', () => {
  const res = validatePins(
    validPinEnv({
      OPEN_ASM_IMAGE_DIGEST: 'PIN_REQUIRED_OPEN_ASM_IMAGE_DIGEST',
      USER_SCANNER_COMMIT_SHA: 'PIN_REQUIRED_USER_SCANNER_COMMIT_SHA',
    }),
  );
  assert.equal(res.ok, false);
  assert.equal(res.errors.length, 2);
  assert.throws(() => assertPinsResolved(validPinEnv({ NODE_IMAGE_DIGEST: '' })));
  assert.throws(() => assertPinsResolved(validPinEnv({ OPEN_ASM_IMAGE_DIGEST: 'latest' })));
  assert.throws(() => assertPinsResolved(validPinEnv({ OPEN_ASM_COMMIT_SHA: 'main' })));

  const loaded = loadGatewayConfig(validPinEnv());
  assert.equal(loaded.port, 3000);
});

test('scrypt password hashing verifies matching password and rejects wrong password', async () => {
  const hash = await hashPassword('CorrectHorseBatteryStaple!');
  assert.ok(hash.startsWith('scrypt$'));
  assert.equal(await verifyPassword('CorrectHorseBatteryStaple!', hash), true);
  assert.equal(await verifyPassword('WrongPassword!', hash), false);
});

test('target validation and strict subdomain scope enforcement', () => {
  assert.deepEqual(validateAndNormalizeTarget({ type: 'domain', value: 'Example.COM.' }), {
    type: 'domain',
    value: 'example.com',
    platform: null,
  });
  assert.deepEqual(
    validateAndNormalizeTarget({ type: 'username', value: '@Alice_Dev', platform: 'GitHub' }),
    { type: 'username', value: 'Alice_Dev', platform: 'github' },
  );
  assert.throws(() => validateAndNormalizeTarget({ type: 'username', value: 'alice' }));
  assert.throws(() => validateAndNormalizeTarget({ type: 'domain', value: 'https://example.com' }));
  assert.throws(() => validateAndNormalizeTarget({ type: 'domain', value: '127.0.0.1' }));
  assert.throws(() => validateAndNormalizeTarget({ type: 'domain', value: 'localhost' }));

  assert.equal(isHostInDomainScope('example.com', 'example.com'), true);
  assert.equal(isHostInDomainScope('api.dev.example.com', 'example.com'), true);
  assert.equal(isHostInDomainScope('example.com.evil.test', 'example.com'), false);
  assert.equal(isHostInDomainScope('notexample.com', 'example.com'), false);
  assert.equal(isHostInDomainScope('10.0.0.1', 'example.com'), false);

  assert.throws(() => assertFindingAllowed('home_address'));
  assert.throws(() => assertFindingAllowed('leaked_password'));
  assert.throws(() => assertFindingAllowed('location_history'));
  assert.throws(() => assertFindingAllowed('family_detail'));
  assert.doesNotThrow(() => assertFindingAllowed('open_port'));
});

test('acceptance test: scan on unverified, expired, or another user target returns 403', async () => {
  const gw = await startTestGateway();
  try {
    // 1. First-run admin setup requires one-time token & locks afterward.
    const setupNoToken = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: { email: 'alice@example.com', password: 'AliceStrongPassword1!' },
    });
    assert.equal(setupNoToken.status, 403);

    const setupWrongToken = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: { email: 'alice@example.com', password: 'AliceStrongPassword1!', setupToken: 'wrong' },
    });
    assert.equal(setupWrongToken.status, 403);

    const setup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: {
        email: 'alice@example.com',
        password: 'AliceStrongPassword1!',
        setupToken: TEST_SETUP_TOKEN,
      },
    });
    assert.equal(setup.status, 201);
    const aliceToken = String(setup.data.token);

    const secondSetup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: {
        email: 'intruder@example.com',
        password: 'IntruderPassword1!',
        setupToken: TEST_SETUP_TOKEN,
      },
    });
    assert.equal(secondSetup.status, 409);

    // 2. Admin creates second user Bob.
    const bobCreate = await apiJson(gw.baseUrl, 'POST', '/auth/users', {
      token: aliceToken,
      body: { email: 'bob@example.com', password: 'BobStrongPassword1!', role: 'owner' },
    });
    assert.equal(bobCreate.status, 201);

    const bobLogin = await apiJson(gw.baseUrl, 'POST', '/auth/login', {
      body: { email: 'bob@example.com', password: 'BobStrongPassword1!' },
    });
    assert.equal(bobLogin.status, 200);
    const bobToken = String(bobLogin.data.token);

    // 3. Alice adds a domain target (starts unverified).
    const targetRes = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token: aliceToken,
      body: { type: 'domain', value: 'example.com' },
    });
    assert.equal(targetRes.status, 201);
    const target = targetRes.data.target as { id: string; verification: { isVerified: boolean } };
    assert.equal(target.verification.isVerified, false);

    // 4. Unauthenticated scan -> 401.
    const unauthScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`);
    assert.equal(unauthScan.status, 401);

    // 5. Alice attempts scan on UNVERIFIED target -> 403.
    const unverifiedScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
    });
    assert.equal(unverifiedScan.status, 403);
    assert.equal(unverifiedScan.data.verificationStatus, 'unverified');

    // Findings & report also blocked until verified -> 403.
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/findings`, { token: aliceToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/report`, { token: aliceToken })).status,
      403,
    );

    // 6. Verify Alice's domain via DNS TXT challenge.
    const challengeRes = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/verify/challenge`, {
      token: aliceToken,
    });
    assert.equal(challengeRes.status, 201);
    const recordName = String(challengeRes.data.recordName);
    const tokenValue = String(challengeRes.data.token);
    assert.equal(recordName, '_exposure-audit.example.com');

    // Wrong TXT value fails.
    gw.dnsRecords.set(recordName, [['exposure-audit-verify=wrong']]);
    const badVerify = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/verify`, {
      token: aliceToken,
    });
    assert.equal(badVerify.status, 400);

    // Correct TXT value succeeds and sets 30-day expiry.
    gw.dnsRecords.set(recordName, [[tokenValue]]);
    const goodVerify = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/verify`, {
      token: aliceToken,
    });
    assert.equal(goodVerify.status, 200);
    const verifiedTarget = goodVerify.data.target as { verification: { isVerified: boolean; expiresAt: string } };
    assert.equal(verifiedTarget.verification.isVerified, true);
    const ttlDays =
      (new Date(verifiedTarget.verification.expiresAt).getTime() - new Date('2026-12-30T10:00:00.000Z').getTime()) /
      (24 * 60 * 60 * 1000);
    assert.equal(ttlDays, VERIFICATION_TTL_DAYS);

    // 7. Bob tries every target route on Alice's VERIFIED target -> ALL 403.
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}`, { token: bobToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, { token: bobToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/findings`, { token: bobToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/report`, { token: bobToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/verify`, { token: bobToken })).status,
      403,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'DELETE', `/targets/${target.id}`, { token: bobToken })).status,
      403,
    );

    // Bob tries reading Alice's scan job -> 403.
    const jobId = generateId();
    gw.store.jobs.set(jobId, {
      id: jobId,
      targetId: target.id,
      tool: 'open_asm',
      scanMode: 'discovery',
      status: 'completed',
      startedAt: new Date(),
      finishedAt: new Date(),
      error: null,
      createdAt: new Date(),
    });
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/scans/${jobId}`, { token: bobToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/scans/${jobId}`, { token: aliceToken })).status, 200);

    // 8. Alice's vulnerability scan without opt-in -> 400.
    const vulnNoOptIn = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
      body: { scanMode: 'vulnerability' },
    });
    assert.equal(vulnNoOptIn.status, 400);

    // 9. Alice's verified discovery scan runs built-in passive DNS & TLS audit (200),
    // while opted-in vulnerability scan remains 501 (Phase 3 open-asm withheld).
    const verifiedScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
      body: { scanMode: 'discovery' },
    });
    assert.equal(verifiedScan.status, 200);
    assert.equal(verifiedScan.data.mode, 'passive_dns_tls');
    assert.equal(verifiedScan.data.findingsCount, 2);

    // Graph and Markdown report enforce ownership/verification and return real data.
    assert.equal(
      (await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/graph`, { token: bobToken })).status,
      403,
    );
    const graphRes = await apiJson(gw.baseUrl, 'GET', `/targets/${target.id}/graph`, { token: aliceToken });
    assert.equal(graphRes.status, 200);
    assert.equal((graphRes.data.nodes as unknown[]).length, 3);
    assert.equal((graphRes.data.edges as unknown[]).length, 2);

    const mdRes = await fetch(`${gw.baseUrl}/targets/${target.id}/report?format=markdown`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(mdRes.status, 200);
    assert.ok((mdRes.headers.get('content-type') ?? '').includes('text/markdown'));
    const mdText = await mdRes.text();
    assert.ok(mdText.includes('# Exposure Audit Report'));
    assert.ok(mdText.includes('dmarc_missing'));

    const optInVulnScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
      body: { scanMode: 'vulnerability', optInVulnerabilityScan: true },
    });
    assert.equal(optInVulnScan.status, 501);
    assert.equal(optInVulnScan.data.code, 'ADAPTER_NOT_CONFIGURED');

    // 10. Advance clock past 30-day expiry: old 12h session is expired (401),
    // and with a fresh session Alice's scan on the expired target returns 403!
    gw.setNow(new Date(new Date('2026-12-30T10:00:00.000Z').getTime() + VERIFICATION_TTL_MS + 1000));
    const oldSessionScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
      body: { scanMode: 'discovery' },
    });
    assert.equal(oldSessionScan.status, 401);

    const aliceRelogin = await apiJson(gw.baseUrl, 'POST', '/auth/login', {
      body: { email: 'alice@example.com', password: 'AliceStrongPassword1!' },
    });
    assert.equal(aliceRelogin.status, 200);
    const aliceFreshToken = String(aliceRelogin.data.token);

    const expiredScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceFreshToken,
      body: { scanMode: 'discovery' },
    });
    assert.equal(expiredScan.status, 403);
    assert.equal(expiredScan.data.verificationStatus, 'expired');

    // 11. Alice deletes target -> cascades jobs/findings/challenges, keeps audit log.
    const delRes = await apiJson(gw.baseUrl, 'DELETE', `/targets/${target.id}`, { token: aliceFreshToken });
    assert.equal(delRes.status, 204);
    assert.equal(gw.store.targets.size, 0);
    assert.equal(gw.store.jobs.size, 0);

    const audit = await apiJson(gw.baseUrl, 'GET', '/audit-log', { token: aliceFreshToken });
    assert.equal(audit.status, 200);
    const actions = (audit.data.entries as Array<{ action: string }>).map((e) => e.action);
    assert.ok(actions.includes('auth.initial_admin_setup'));
    assert.ok(actions.includes('auth.login'));
    assert.ok(actions.includes('target.created'));
    assert.ok(actions.includes('target.verified'));
    assert.ok(actions.includes('scan.denied'));
    assert.ok(actions.includes('target.deleted'));
  } finally {
    await gw.close();
  }
});

test('email OTP never leaks code in HTTP response and username proof stays scoped to one platform', async () => {
  const gw = await startTestGateway({ enableEmail: true, enableBio: true });
  try {
    const setup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: {
        email: 'owner@example.com',
        password: 'OwnerStrongPassword1!',
        setupToken: TEST_SETUP_TOKEN,
      },
    });
    const token = String(setup.data.token);

    // Email OTP flow.
    const emailTargetRes = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token,
      body: { type: 'email', value: 'owner@example.com' },
    });
    const emailTargetId = (emailTargetRes.data.target as { id: string }).id;

    const otpChallenge = await apiJson(gw.baseUrl, 'POST', `/targets/${emailTargetId}/verify/challenge`, { token });
    assert.equal(otpChallenge.status, 201);
    assert.equal(otpChallenge.data.token, undefined); // Never leaked in response!
    assert.equal(gw.sentOtps.length, 1);

    const wrongOtp = await apiJson(gw.baseUrl, 'POST', `/targets/${emailTargetId}/verify`, {
      token,
      body: { code: '00000000' },
    });
    assert.equal(wrongOtp.status, 400);
    assert.equal(wrongOtp.data.attemptsRemaining, 4);

    const rightOtp = await apiJson(gw.baseUrl, 'POST', `/targets/${emailTargetId}/verify`, {
      token,
      body: { code: gw.sentOtps[0].code },
    });
    assert.equal(rightOtp.status, 200);

    // Username proof scoped per platform.
    const ghTarget = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token,
      body: { type: 'username', value: 'owner_dev', platform: 'github' },
    });
    const glTarget = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token,
      body: { type: 'username', value: 'owner_dev', platform: 'gitlab' },
    });
    const ghId = (ghTarget.data.target as { id: string }).id;
    const glId = (glTarget.data.target as { id: string }).id;

    const bioChallenge = await apiJson(gw.baseUrl, 'POST', `/targets/${ghId}/verify/challenge`, { token });
    assert.equal(bioChallenge.status, 201);
    gw.bioMap.set('github:owner_dev', `Security engineer | ${String(bioChallenge.data.token)}`);

    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${ghId}/verify`, { token })).status,
      200,
    );
    // Same username on gitlab remains unverified -> scan returns 403!
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${glId}/scans`, { token })).status,
      403,
    );
  } finally {
    await gw.close();
  }
});

test('email OTP fails closed with 503 when SMTP is unconfigured', async () => {
  const gw = await startTestGateway({ enableEmail: false, enableBio: false });
  try {
    const setup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: {
        email: 'owner@example.com',
        password: 'OwnerStrongPassword1!',
        setupToken: TEST_SETUP_TOKEN,
      },
    });
    const token = String(setup.data.token);
    const emailTarget = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token,
      body: { type: 'email', value: 'owner@example.com' },
    });
    const emailId = (emailTarget.data.target as { id: string }).id;
    const challenge = await apiJson(gw.baseUrl, 'POST', `/targets/${emailId}/verify/challenge`, { token });
    assert.equal(challenge.status, 503);

    const userTarget = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token,
      body: { type: 'username', value: 'owner_dev', platform: 'github' },
    });
    const userId = (userTarget.data.target as { id: string }).id;
    const bioChallenge = await apiJson(gw.baseUrl, 'POST', `/targets/${userId}/verify/challenge`, { token });
    assert.equal(bioChallenge.status, 501);
  } finally {
    await gw.close();
  }
});

test('passive DNS/TLS analyzer, ranked report, graph builder, and durable dev store work cleanly', async () => {
  const dnsFindings = analyzeDnsSnapshot({
    domain: 'example.com',
    a: ['93.184.216.34'],
    aaaa: [],
    ns: ['ns1.example.com'],
    mx: [{ exchange: 'mail.example.com', priority: 10 }],
    txt: ['v=spf1 +all'],
    dmarcTxt: [],
    caa: [],
  });
  assert.ok(dnsFindings.some((f) => f.type === 'spf_permissive' && f.severity === 'high'));
  assert.ok(dnsFindings.some((f) => f.type === 'dmarc_missing' && f.severity === 'high'));
  assert.ok(dnsFindings.some((f) => f.type === 'caa_missing' && f.severity === 'low'));

  const tlsFindings = analyzeTlsSnapshot('example.com', {
    reachable: true,
    protocol: 'TLSv1.1',
    authorized: false,
    authorizationError: 'CERT_HAS_EXPIRED',
    validTo: '2026-01-01',
    daysUntilExpiry: -10,
    issuer: 'Test CA',
    error: null,
  });
  assert.ok(tlsFindings.some((f) => f.type === 'tls_expired' && f.severity === 'critical'));
  assert.ok(tlsFindings.some((f) => f.type === 'tls_legacy_protocol' && f.severity === 'high'));

  const targetView = {
    id: generateId(),
    ownerId: generateId(),
    type: 'domain' as const,
    value: 'example.com',
    platform: null,
    verification: {
      isVerified: true,
      isExpired: false,
      status: 'verified' as const,
      verifiedAt: '2026-12-30T10:00:00.000Z',
      expiresAt: '2027-01-29T10:00:00.000Z',
    },
    createdAt: '2026-12-30T10:00:00.000Z',
  };
  const storedFindings = [...dnsFindings, ...tlsFindings].map((f) => ({
    ...f,
    id: generateId(),
    targetId: targetView.id,
    firstSeen: new Date(),
    lastSeen: new Date(),
  }));

  const report = buildRankedReport(targetView, storedFindings);
  assert.equal(report.findings[0].severity, 'critical');
  assert.ok(report.findings[0].fixStep.length > 10);
  const markdown = renderReportMarkdown(report);
  assert.ok(markdown.includes('| 1 | critical |'));

  const graph = buildExposureGraph(targetView, storedFindings);
  assert.equal(graph.nodes.length, storedFindings.length + 1);
  assert.equal(graph.edges.length, storedFindings.length);

  // LocalFileGatewayStore persistence across reload.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gateway-store-'));
  const tmpFile = path.join(tmpDir, 'gateway.json');
  try {
    const storeA = new LocalFileGatewayStore(tmpFile);
    const user = await storeA.createFirstUserAsAdmin({
      email: 'persist@example.com',
      passwordHash: await hashPassword('PersistPassword1!'),
    });
    assert.ok(user);
    await storeA.createTarget({ ownerId: user.id, type: 'domain', value: 'example.com', platform: null });

    const storeB = new LocalFileGatewayStore(tmpFile);
    assert.equal(await storeB.countUsers(), 1);
    const reloaded = await storeB.findUserByEmail('persist@example.com');
    assert.ok(reloaded);
    const targets = await storeB.listTargetsByOwner(reloaded.id);
    assert.equal(targets.length, 1);
    assert.equal(targets[0].value, 'example.com');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('first-run setup fails closed with 503 when INITIAL_SETUP_TOKEN is unset', async () => {
  const gw = await startTestGateway({ setupToken: null });
  try {
    const statusRes = await apiJson(gw.baseUrl, 'GET', '/auth/status');
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.data.needsInitialSetup, true);
    assert.equal(statusRes.data.setupTokenConfigured, false);

    const setupRes = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: { email: 'admin@example.com', password: 'AdminStrongPassword1!' },
    });
    assert.equal(setupRes.status, 503);
  } finally {
    await gw.close();
  }
});

test('login rate limit, email OTP resend cooldown/hourly cap/expiry, and admin isolation on owner target', async () => {
  const gw = await startTestGateway({ enableEmail: true });
  try {
    // 1. Setup admin (Alice) and owner (Bob).
    const setup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: {
        email: 'alice@example.com',
        password: 'AliceStrongPassword1!',
        setupToken: TEST_SETUP_TOKEN,
      },
    });
    const adminToken = String(setup.data.token);

    await apiJson(gw.baseUrl, 'POST', '/auth/users', {
      token: adminToken,
      body: { email: 'bob@example.com', password: 'BobStrongPassword1!', role: 'owner' },
    });

    // 2. Login attempt limit returns 429 on 11th failed attempt.
    for (let i = 0; i < 10; i += 1) {
      const attempt = await apiJson(gw.baseUrl, 'POST', '/auth/login', {
        body: { email: 'bob@example.com', password: 'WrongPassword!' },
      });
      assert.equal(attempt.status, 401);
    }
    const lockedLogin = await apiJson(gw.baseUrl, 'POST', '/auth/login', {
      body: { email: 'bob@example.com', password: 'WrongPassword!' },
    });
    assert.equal(lockedLogin.status, 429);

    // Advance clock past 15-minute login window -> Bob logs in cleanly.
    const t0 = new Date('2026-12-30T10:16:00.000Z');
    gw.setNow(t0);
    const bobLogin = await apiJson(gw.baseUrl, 'POST', '/auth/login', {
      body: { email: 'bob@example.com', password: 'BobStrongPassword1!' },
    });
    assert.equal(bobLogin.status, 200);
    const bobToken = String(bobLogin.data.token);

    // 3. Bob creates and verifies an email target; test resend cooldown, expiry, and hourly cap.
    const bobTargetRes = await apiJson(gw.baseUrl, 'POST', '/targets', {
      token: bobToken,
      body: { type: 'email', value: 'bob@example.com' },
    });
    const bobTargetId = (bobTargetRes.data.target as { id: string }).id;

    // 1st challenge succeeds; immediate resend is blocked (429 cooldown).
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify/challenge`, { token: bobToken })).status,
      201,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify/challenge`, { token: bobToken })).status,
      429,
    );

    // Advance 61s x 4 more -> 5th challenge succeeds, 6th within the hour returns 429!
    for (let i = 1; i <= 4; i += 1) {
      gw.setNow(new Date(t0.getTime() + i * 61 * 1000));
      assert.equal(
        (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify/challenge`, { token: bobToken })).status,
        201,
      );
    }
    gw.setNow(new Date(t0.getTime() + 5 * 61 * 1000));
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify/challenge`, { token: bobToken })).status,
      429,
    );

    // Advance 16 minutes -> latest challenge code is expired (400).
    const lastCode = gw.sentOtps[gw.sentOtps.length - 1].code;
    gw.setNow(new Date(t0.getTime() + 25 * 60 * 1000));
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify`, {
        token: bobToken,
        body: { code: lastCode },
      })).status,
      400,
    );

    // Advance past 1h -> new challenge works and verifies Bob's target.
    gw.setNow(new Date(t0.getTime() + 65 * 60 * 1000));
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify/challenge`, { token: bobToken })).status,
      201,
    );
    assert.equal(
      (await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify`, {
        token: bobToken,
        body: { code: gw.sentOtps[gw.sentOtps.length - 1].code },
      })).status,
      200,
    );

    // 4. Admin (Alice) CANNOT read, scan, verify, delete, or view graph/findings/report/jobs of owner (Bob)!
    const bobJobId = generateId();
    gw.store.jobs.set(bobJobId, {
      id: bobJobId,
      targetId: bobTargetId,
      tool: 'user_scanner',
      scanMode: 'identity',
      status: 'completed',
      startedAt: new Date(),
      finishedAt: new Date(),
      error: null,
      createdAt: new Date(),
    });

    assert.equal((await apiJson(gw.baseUrl, 'GET', `/targets/${bobTargetId}`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/scans`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/targets/${bobTargetId}/findings`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/targets/${bobTargetId}/graph`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/targets/${bobTargetId}/report`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'POST', `/targets/${bobTargetId}/verify`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'DELETE', `/targets/${bobTargetId}`, { token: adminToken })).status, 403);
    assert.equal((await apiJson(gw.baseUrl, 'GET', `/scans/${bobJobId}`, { token: adminToken })).status, 403);
  } finally {
    await gw.close();
  }
});
