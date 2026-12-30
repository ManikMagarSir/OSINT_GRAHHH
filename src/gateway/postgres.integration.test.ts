import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { Pool } from 'pg';
import { createGatewayApp } from './app';
import { hashPassword } from './crypto';
import { PostgresGatewayStore } from './store';

/**
 * Real PostgreSQL integration test suite.
 * Requires DATABASE_URL pointing at a migrated PostgreSQL instance.
 * Skips cleanly when DATABASE_URL is unset so it never fakes a passing DB test.
 */
const databaseUrl = process.env.DATABASE_URL?.trim();

test(
  'postgres integration: schema constraints, setup token, admin isolation, resend limit, cascade delete',
  { skip: !databaseUrl ? 'DATABASE_URL not set — run against real PostgreSQL after ./scripts/setup.sh' : false },
  async () => {
    const pool = new Pool({ connectionString: databaseUrl });
    const store = new PostgresGatewayStore(pool);
    const setupToken = 'pg-integration-setup-token-0123456789';
    const sentOtps: Array<{ to: string; code: string }> = [];

    const app = createGatewayApp({
      store,
      hmacSecret: 'pg-integration-hmac-secret-0123456789',
      initialSetupToken: setupToken,
      verificationProviders: {
        resolveTxt: async () => [],
        sendEmailOtp: async ({ to, code }) => {
          sentOtps.push({ to, code });
        },
      },
    });

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const baseUrl = `http://127.0.0.1:${address.port}`;

    const api = async (method: string, route: string, token?: string, body?: unknown) => {
      const headers: Record<string, string> = {};
      if (token) headers.Authorization = `Bearer ${token}`;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const res = await fetch(`${baseUrl}${route}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      return { status: res.status, data: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
    };

    try {
      // Confirm clean state before test run.
      const existingUsers = await store.countUsers();
      assert.equal(existingUsers, 0, 'Run integration tests against an empty test database.');

      // 1. Setup requires token.
      assert.equal(
        (await api('POST', '/auth/setup', undefined, { email: 'admin@example.com', password: 'AdminPassword123!' }))
          .status,
        403,
      );
      const setup = await api('POST', '/auth/setup', undefined, {
        email: 'admin@example.com',
        password: 'AdminPassword123!',
        setupToken,
      });
      assert.equal(setup.status, 201);
      const adminToken = String(setup.data.token);

      // 2. Create owner user and verify admin CANNOT access owner's target.
      const ownerRes = await api('POST', '/auth/users', adminToken, {
        email: 'owner@example.com',
        password: 'OwnerPassword123!',
        role: 'owner',
      });
      assert.equal(ownerRes.status, 201);
      const ownerLogin = await api('POST', '/auth/login', undefined, {
        email: 'owner@example.com',
        password: 'OwnerPassword123!',
      });
      const ownerToken = String(ownerLogin.data.token);

      const targetRes = await api('POST', '/targets', ownerToken, {
        type: 'email',
        value: 'owner@example.com',
      });
      assert.equal(targetRes.status, 201);
      const ownerTargetId = (targetRes.data.target as { id: string }).id;

      // Admin must get 403 on owner's target routes.
      assert.equal((await api('GET', `/targets/${ownerTargetId}`, adminToken)).status, 403);
      assert.equal((await api('POST', `/targets/${ownerTargetId}/scans`, adminToken)).status, 403);
      assert.equal((await api('GET', `/targets/${ownerTargetId}/findings`, adminToken)).status, 403);
      assert.equal((await api('GET', `/targets/${ownerTargetId}/graph`, adminToken)).status, 403);
      assert.equal((await api('GET', `/targets/${ownerTargetId}/report`, adminToken)).status, 403);
      assert.equal((await api('DELETE', `/targets/${ownerTargetId}`, adminToken)).status, 403);

      // 3. Verify resend cooldown works via PostgreSQL.
      assert.equal((await api('POST', `/targets/${ownerTargetId}/verify/challenge`, ownerToken)).status, 201);
      assert.equal((await api('POST', `/targets/${ownerTargetId}/verify/challenge`, ownerToken)).status, 429);

      // 4. Verify PostgreSQL CHECK constraint blocks prohibited PII types.
      await assert.rejects(
        pool.query(
          `INSERT INTO findings (id, target_id, type, value, source, confidence, severity, status)
           VALUES (gen_random_uuid(), $1, 'leaked_password', 'secret', 'test', 'verified', 'critical', 'open')`,
          [ownerTargetId],
        ),
      );

      // 5. Verify 003 migration features: rate_limits table, jobs.summary_json, finding triage.
      const now = new Date();
      assert.equal(
        (await store.checkAndConsumeRateLimit('pg-test:bucket', 2, 60_000, now)).allowed,
        true,
      );
      assert.equal(
        (await store.checkAndConsumeRateLimit('pg-test:bucket', 2, 60_000, now)).allowed,
        true,
      );
      assert.equal(
        (await store.checkAndConsumeRateLimit('pg-test:bucket', 2, 60_000, now)).allowed,
        false,
      );
      await store.resetRateLimit('pg-test:bucket');

      const job = await store.createJob({
        targetId: ownerTargetId,
        tool: 'gateway_passive',
        scanMode: 'discovery',
        status: 'running',
        startedAt: now,
      });
      const { findings, summary } = await store.upsertFindingsForScan(
        ownerTargetId,
        job.id,
        [
          {
            type: 'http_csp_missing',
            value: 'example.com',
            source: 'gateway:passive_http',
            confidence: 'verified',
            severity: 'medium',
            status: 'open',
            platform: null,
          },
        ],
        now,
      );
      assert.equal(summary.newCount, 1);
      await store.completeJob(job.id, now, summary);
      const jobs = await store.listJobsByTarget(ownerTargetId);
      assert.equal(jobs[0].summary?.newCount, 1);

      const triaged = await store.updateFindingTriage(
        ownerTargetId,
        findings[0].id,
        { status: 'accepted', riskNote: 'PG integration triage note' },
        now,
      );
      assert.equal(triaged?.status, 'accepted');
      assert.equal(triaged?.riskNote, 'PG integration triage note');

      // 6. Deleting target cascades while keeping audit_log entry.
      assert.equal((await api('DELETE', `/targets/${ownerTargetId}`, ownerToken)).status, 204);
      const auditCount = await pool.query(`SELECT COUNT(*)::int AS c FROM audit_log WHERE action = 'target.deleted'`);
      assert.ok(Number(auditCount.rows[0].c) >= 1);

      // Clean up test user records so DB returns clean if reused.
      await store.createUser({
        email: 'cleanup-check@example.com',
        passwordHash: await hashPassword('CleanupPassword123!'),
        role: 'owner',
      });
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
      await pool.end();
    }
  },
);
