import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createGatewayApp } from './app';
import { assertPinsResolved, loadGatewayConfig, validatePins } from './config';
import { generateId, hashPassword, verifyPassword } from './crypto';
import { MemoryGatewayStore } from './store';
import {
  assertFindingAllowed,
  isHostInDomainScope,
  validateAndNormalizeTarget,
} from './validation';
import { VERIFICATION_TTL_DAYS, VERIFICATION_TTL_MS, type VerificationProviders } from './verification';

const VALID_DIGEST = `sha256:${'a'.repeat(64)}`;
const VALID_SHA = 'b'.repeat(40);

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

async function startTestGateway(options?: { enableEmail?: boolean; enableBio?: boolean }): Promise<TestHarness> {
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
    verificationProviders: providers,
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
    // 1. First-run admin setup & lock check.
    const setup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: { email: 'alice@example.com', password: 'AliceStrongPassword1!' },
    });
    assert.equal(setup.status, 201);
    const aliceToken = String(setup.data.token);

    const secondSetup = await apiJson(gw.baseUrl, 'POST', '/auth/setup', {
      body: { email: 'intruder@example.com', password: 'IntruderPassword1!' },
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

    // 9. Alice's verified discovery scan passes scope check -> 501 (Phase 3 adapter withheld).
    const verifiedScan = await apiJson(gw.baseUrl, 'POST', `/targets/${target.id}/scans`, {
      token: aliceToken,
      body: { scanMode: 'discovery' },
    });
    assert.equal(verifiedScan.status, 501);
    assert.equal(verifiedScan.data.code, 'ADAPTER_NOT_CONFIGURED');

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
      body: { email: 'owner@example.com', password: 'OwnerStrongPassword1!' },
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
      body: { email: 'owner@example.com', password: 'OwnerStrongPassword1!' },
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
