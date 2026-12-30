import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { detectScanInput } from '../shared/detect';
import { maskApiKey, normalizeAiBaseUrl, runAiOsintAgent } from './aiAgent';
import { createInstantScanApp } from './app';
import { extractHtmlMediaMeta, extractPlatformProfile } from './emailAndUsername';
import { inspectOsintEntity } from './osintInspect';
import {
  executeOsintTool,
  isBlockedIpAddress,
  OSINT_TOOLS_METADATA,
  sanitizeExternalUrl,
} from './osintTools';
import { buildScanGraph, buildScanReport, renderScanMarkdown } from './scanReport';
import { SqliteScanStore, type InstantFindingCandidate } from './sqliteStore';

test('detectScanInput auto-detects email, domain, URL, and username while blocking private IPs', () => {
  assert.deepEqual(detectScanInput('Alice@Example.COM'), { type: 'email', value: 'alice@example.com' });
  assert.deepEqual(detectScanInput('Example.COM.'), { type: 'domain', value: 'example.com' });
  assert.deepEqual(detectScanInput('https://sub.example.com/login?foo=bar'), {
    type: 'domain',
    value: 'sub.example.com',
  });
  assert.deepEqual(detectScanInput('@octocat'), { type: 'username', value: 'octocat' });
  assert.deepEqual(detectScanInput('octocat'), { type: 'username', value: 'octocat' });

  // Forced override.
  assert.deepEqual(detectScanInput('my.handle', 'username'), { type: 'username', value: 'my.handle' });

  // SSRF safety: block private/loopback literals.
  assert.throws(() => detectScanInput('127.0.0.1'));
  assert.throws(() => detectScanInput('http://127.0.0.1:3000'));
  assert.throws(() => detectScanInput('localhost'));
  assert.throws(() => detectScanInput('192.168.1.1'));
  assert.throws(() => detectScanInput('10.0.0.5'));
  assert.throws(() => detectScanInput('admin@localhost'));
  assert.throws(() => detectScanInput('   '));
});

test('SqliteScanStore persists scans/findings across reload, computes rescan diffs, and keeps accepted triage', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exposure-sqlite-'));
  const dbPath = path.join(tmpDir, 'audit.sqlite');
  try {
    const store1 = new SqliteScanStore(dbPath);
    const scan1 = store1.createScan('domain', 'example.com', new Date('2026-12-30T10:00:00Z'));
    const done1 = store1.completeScan(
      scan1.id,
      'domain',
      'example.com',
      [
        {
          type: 'dmarc_missing',
          value: '_dmarc.example.com',
          source: 'gateway:passive_dns',
          confidence: 'verified',
          severity: 'high',
          status: 'open',
          platform: null,
        },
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
      new Date('2026-12-30T10:00:02Z'),
    );
    assert.deepEqual(done1.summary, { totalCount: 2, newCount: 2, persistedCount: 0, resolvedCount: 0 });

    const cspFinding = done1.findings.find((f) => f.type === 'http_csp_missing')!;
    store1.updateFindingTriage(cspFinding.id, 'accepted', 'Tracked in ticket SEC-9');
    store1.close();

    // Reload from disk.
    const store2 = new SqliteScanStore(dbPath);
    const scan2 = store2.createScan('domain', 'example.com', new Date('2026-12-30T11:00:00Z'));
    const done2 = store2.completeScan(
      scan2.id,
      'domain',
      'example.com',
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
        {
          type: 'http_hsts_missing',
          value: 'example.com',
          source: 'gateway:passive_http',
          confidence: 'verified',
          severity: 'medium',
          status: 'open',
          platform: null,
        },
      ],
      new Date('2026-12-30T11:00:02Z'),
    );
    assert.deepEqual(done2.summary, { totalCount: 2, newCount: 1, persistedCount: 1, resolvedCount: 1 });
    assert.equal(done2.findings.find((f) => f.type === 'http_csp_missing')?.status, 'accepted');
    assert.equal(
      done2.findings.find((f) => f.type === 'http_csp_missing')?.riskNote,
      'Tracked in ticket SEC-9',
    );
    assert.equal(store2.listScans().length, 2);

    assert.equal(store2.deleteScan(scan1.id), true);
    assert.equal(store2.listScans().length, 1);
    store2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('instant scan API runs with zero login/verification, supports triage, graph, markdown export, and delete', async () => {
  const store = new SqliteScanStore(':memory:');
  const app = createInstantScanApp({
    store,
    auditor: async (type, value) => {
      if (type === 'username') {
        return [
          {
            type: 'username_profile_found',
            value: `https://github.com/${value}`,
            source: 'scanner:username_github',
            confidence: 'medium',
            severity: 'low',
            status: 'open',
            platform: 'github',
            url: `https://github.com/${value}`,
          },
          {
            type: 'username_check_unknown',
            value: 'reddit returned HTTP 403',
            source: 'scanner:username_reddit',
            confidence: 'unknown',
            severity: 'info',
            status: 'unknown',
            platform: 'reddit',
          },
        ];
      }
      return [];
    },
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const health = await fetch(`${baseUrl}/healthz`).then((r) => r.json() as Promise<{ storage: string }>);
    assert.equal(health.storage, 'sqlite');

    // Reject private IP cleanly.
    const badRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: '127.0.0.1' }),
    });
    assert.equal(badRes.status, 400);

    // Instant username scan — no auth header, no verification.
    const scanRes = await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: '@octocat' }),
    });
    assert.equal(scanRes.status, 200);
    const payload = (await scanRes.json()) as {
      scan: { id: string; inputType: string; inputValue: string };
      report: { findings: Array<{ id: string; type: string; fixStep: string }> };
      graph: { nodes: Array<{ kind: string }> };
    };
    assert.equal(payload.scan.inputType, 'username');
    assert.equal(payload.scan.inputValue, 'octocat');
    assert.equal(payload.report.findings.length, 2);
    assert.ok(payload.graph.nodes.some((n) => n.kind === 'profile'));

    // Triage update persists.
    const ghFinding = payload.report.findings.find((f) => f.type === 'username_profile_found')!;
    const triageRes = await fetch(`${baseUrl}/api/findings/${ghFinding.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'accepted', riskNote: 'My main account' }),
    });
    assert.equal(triageRes.status, 200);

    // Markdown export contains note & profile URL.
    const mdRes = await fetch(`${baseUrl}/api/scans/${payload.scan.id}/report?format=markdown`);
    assert.equal(mdRes.status, 200);
    const mdText = await mdRes.text();
    assert.ok(mdText.includes('My main account'));
    assert.ok(mdText.includes('https://github.com/octocat'));

    // History lists scan, delete removes it.
    const listRes = (await fetch(`${baseUrl}/api/scans`).then((r) => r.json())) as { scans: unknown[] };
    assert.equal(listRes.scans.length, 1);

    const delRes = await fetch(`${baseUrl}/api/scans/${payload.scan.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 204);

    // Direct pure report/graph helpers check.
    const dummyScan = store.createScan('domain', 'test.example');
    const dummyReport = buildScanReport(dummyScan, []);
    const dummyGraph = buildScanGraph(dummyScan, []);
    assert.equal(dummyGraph.nodes.length, 1);
    assert.ok(renderScanMarkdown(dummyReport).includes('# Exposure Audit Report: test.example'));
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    store.close();
  }
});

test('AI URL validation, key masking, and OSINT tool SSRF guards work strictly', async () => {
  assert.equal(normalizeAiBaseUrl('https://api.openai.com/v1/chat/completions'), 'https://api.openai.com/v1');
  assert.equal(normalizeAiBaseUrl('https://openrouter.ai/api/v1/'), 'https://openrouter.ai/api/v1');
  assert.throws(() => normalizeAiBaseUrl('http://api.openai.com/v1'));
  assert.throws(() => normalizeAiBaseUrl('https://user:pass@api.openai.com/v1'));
  assert.throws(() => normalizeAiBaseUrl('http://169.254.169.254/latest/meta-data', true));
  assert.throws(() => normalizeAiBaseUrl('http://127.0.0.1:11434/v1', false));
  assert.equal(normalizeAiBaseUrl('http://localhost:11434/v1', true), 'http://localhost:11434/v1');

  assert.equal(maskApiKey('sk-1234567890abcd'), 'sk-1…abcd');
  assert.equal(maskApiKey('short'), '••••');
  assert.equal(maskApiKey(''), null);

  assert.equal(isBlockedIpAddress('127.0.0.1'), true);
  assert.equal(isBlockedIpAddress('::ffff:127.0.0.1'), true);
  assert.equal(isBlockedIpAddress('169.254.169.254'), true);
  assert.equal(isBlockedIpAddress('93.184.216.34'), false);

  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeExternalUrl('http://127.0.0.1:3000/admin'), null);
  assert.equal(sanitizeExternalUrl('https://example.com/security.txt'), 'https://example.com/security.txt');

  const recorded: InstantFindingCandidate[] = [];
  const blockedFetch = await executeOsintTool(
    'fetch_public_page',
    { url: 'http://169.254.169.254/latest/meta-data' },
    { recordFinding: (c) => recorded.push(c) },
  );
  assert.equal(blockedFetch.ok, false);

  // Test crt.sh, RDAP, HTML excerpt stripping, and record_finding with mock fetch.
  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('crt.sh')) {
      return new Response(
        JSON.stringify([
          { name_value: '*.api.example.com\napi.example.com\nother.org' },
          { name_value: 'status.example.com' },
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('rdap.org')) {
      return new Response(
        JSON.stringify({
          ldhName: 'example.com',
          status: ['client transfer prohibited'],
          events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
          nameservers: [{ ldhName: 'a.iana-servers.net' }],
          entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }],
        }),
        { status: 200, headers: { 'content-type': 'application/rdap+json' } },
      );
    }
    if (url.includes('example.com/about')) {
      return new Response(
        '<html><head><title>About</title><meta name="description" content="Demo page"></head><body><script>evil()</script><h1>Hello</h1></body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } },
      );
    }
    return new Response('blocked', { status: 403 });
  };

  const crt = await executeOsintTool(
    'subdomain_crt_lookup',
    { domain: 'example.com' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: mockFetch },
  );
  assert.equal(crt.ok, true);
  assert.deepEqual(crt.data.subdomains, ['api.example.com', 'status.example.com']);

  const rdap = await executeOsintTool(
    'rdap_lookup',
    { domain: 'example.com' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: mockFetch },
  );
  assert.equal(rdap.ok, true);
  assert.equal(rdap.data.registrar, 'Example Registrar');

  const page = await executeOsintTool(
    'fetch_public_page',
    { url: 'https://example.com/about' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: mockFetch },
  );
  assert.equal(page.ok, true);
  assert.equal(page.data.title, 'About');
  assert.equal(String(page.data.excerpt).includes('evil()'), false);

  const userCheck = await executeOsintTool(
    'check_username_platforms',
    { username: 'octocat', platforms: ['reddit'] },
    { recordFinding: (c) => recorded.push(c), fetchImpl: mockFetch },
  );
  assert.equal(userCheck.ok, true);
  assert.equal((userCheck.data.results as Array<{ status: string }>)[0].status, 'unknown');

  const rec = await executeOsintTool(
    'record_finding',
    {
      type: 'subdomain_exposed',
      value: 'api.example.com',
      severity: 'low',
      status: 'open',
      url: 'javascript:alert(1)',
      evidence: 'Found in crt.sh CT logs',
      fixStep: 'Confirm api.example.com is intended to be public.',
    },
    { recordFinding: (c) => recorded.push(c) },
  );
  assert.equal(rec.ok, true);
  assert.equal(recorded.length, 1);
  assert.equal(recorded[0].url, null);
  assert.equal(OSINT_TOOLS_METADATA.length, 13);

  // Shodan InternetDB blocks private IP and parses public IP ports/CVEs.
  const shodanBlocked = await executeOsintTool(
    'shodan_internetdb_lookup',
    { target: '127.0.0.1' },
    { recordFinding: (c) => recorded.push(c) },
  );
  assert.equal(shodanBlocked.ok, false);

  const extraMockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('internetdb.shodan.io')) {
      return new Response(
        JSON.stringify({ ports: [80, 443], cpes: ['cpe:/a:nginx:nginx'], hostnames: ['example.com'], tags: [], vulns: ['CVE-2024-0001'] }),
        { status: 200 },
      );
    }
    if (url.includes('api.github.com/users/octocat/repos')) {
      return new Response(
        JSON.stringify([{ name: 'hello-world', description: 'Demo', language: 'JS', stargazers_count: 5, fork: false }]),
        { status: 200 },
      );
    }
    if (url.includes('api.github.com/users/octocat/events/public')) {
      return new Response(
        JSON.stringify([
          {
            type: 'PushEvent',
            repo: { name: 'octocat/hello-world' },
            payload: { commits: [{ author: { email: 'dev@example.com', name: 'Octo' } }] },
          },
        ]),
        { status: 200 },
      );
    }
    if (url.includes('api.github.com/users/octocat')) {
      return new Response(
        JSON.stringify({ login: 'octocat', public_repos: 1, followers: 10, html_url: 'https://github.com/octocat' }),
        { status: 200 },
      );
    }
    if (url.includes('web.archive.org/cdx')) {
      return new Response(
        JSON.stringify([
          ['original', 'timestamp', 'statuscode', 'mimetype'],
          ['https://example.com/', '20250101000000', '200', 'text/html'],
          ['https://example.com/.env', '20250102000000', '200', 'text/plain'],
        ]),
        { status: 200 },
      );
    }
    return new Response('rate limited', { status: 403 });
  };

  const shodanOk = await executeOsintTool(
    'shodan_internetdb_lookup',
    { target: '93.184.216.34' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: extraMockFetch },
  );
  assert.equal(shodanOk.ok, true);
  assert.ok(shodanOk.summary.includes('2 open port(s)'));
  assert.ok(shodanOk.summary.includes('1 CVE(s)'));

  const ghOk = await executeOsintTool(
    'github_osint_lookup',
    { username: 'octocat' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: extraMockFetch },
  );
  assert.equal(ghOk.ok, true);
  assert.equal((ghOk.data.commitEmails as Array<{ email: string }>)[0].email, 'dev@example.com');

  const waybackOk = await executeOsintTool(
    'wayback_archive_lookup',
    { domain: 'example.com' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: extraMockFetch },
  );
  assert.equal(waybackOk.ok, true);
  assert.equal(waybackOk.data.sensitiveCount, 1);
  assert.equal((waybackOk.data.sensitiveHits as Array<{ url: string }>)[0].url, 'https://example.com/.env');
});

test('runAiOsintAgent executes multi-turn OpenAI tool calls and API keeps API keys masked', async () => {
  // Verify multi-turn tool loop with a simulated OpenAI-compatible provider.
  let turn = 0;
  const llmFetch: typeof fetch = async () => {
    turn += 1;
    if (turn === 1) {
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'call_1',
                    type: 'function',
                    function: { name: 'rdap_lookup', arguments: JSON.stringify({ domain: 'example.com' }) },
                  },
                  {
                    id: 'call_2',
                    type: 'function',
                    function: { name: 'record_finding', arguments: '{not-valid-json' },
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (turn === 2) {
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'call_3',
                    type: 'function',
                    function: {
                      name: 'record_finding',
                      arguments: JSON.stringify({
                        type: 'domain_registered',
                        value: 'example.com (Example Registrar)',
                        severity: 'info',
                        status: 'open',
                        fixStep: 'Verify registrar lock is enabled.',
                      }),
                    },
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      );
    }
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              role: 'assistant',
              content: 'Domain is registered with Example Registrar. Enable registrar lock if not already active.',
            },
          },
        ],
      }),
      { status: 200 },
    );
  };

  const toolFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        ldhName: 'example.com',
        entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }],
      }),
      { status: 200 },
    );

  const agentResult = await runAiOsintAgent({
    config: { baseUrl: 'https://api.example-llm.test/v1', model: 'test-model', apiKey: 'sk-test-1234567890' },
    inputType: 'domain',
    inputValue: 'example.com',
    fetchImpl: llmFetch,
    toolFetchImpl: toolFetch,
  });

  assert.equal(agentResult.steps, 3);
  assert.equal(agentResult.toolTrace.length, 3);
  assert.equal(agentResult.toolTrace[1].ok, false); // malformed JSON recovered cleanly
  assert.equal(agentResult.findings.length, 1);
  assert.ok(agentResult.summary.includes('Example Registrar'));

  // Verify Express API config masking, key non-leak across changed baseUrl, and AI scan persistence.
  const store = new SqliteScanStore(':memory:');
  const app = createInstantScanApp({
    store,
    aiTester: async (cfg) => ({ ok: true, models: [cfg.model], message: 'ok' }),
    aiRunner: async ({ onEvent }) => {
      onEvent?.({ type: 'step', step: 1, maxSteps: 10, phase: 'thinking' });
      onEvent?.({ type: 'tool_start', step: 1, tool: 'rdap_lookup', args: { domain: 'example.com' } });
      onEvent?.({ type: 'tool_result', entry: agentResult.toolTrace[0] });
      onEvent?.({ type: 'finding', finding: agentResult.findings[0] });
      return agentResult;
    },
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const toolsRes = (await fetch(`${baseUrl}/api/ai/tools`).then((r) => r.json())) as { tools: unknown[] };
    assert.equal(toolsRes.tools.length, 13);

    const saveRes = (await fetch(`${baseUrl}/api/ai/config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        baseUrl: 'https://api.openai.com/v1',
        model: 'gpt-4.1-mini',
        apiKey: 'sk-secret-key-9876',
      }),
    }).then((r) => r.json())) as Record<string, unknown>;
    assert.equal(saveRes.configured, true);
    assert.equal(saveRes.hasApiKey, true);
    assert.equal(saveRes.apiKeyPreview, 'sk-s…9876');
    assert.equal('apiKey' in saveRes, false);

    // Changing baseUrl without passing a new key must NOT retain the previous provider's key.
    const switchedRes = (await fetch(`${baseUrl}/api/ai/config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseUrl: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4.1-mini' }),
    }).then((r) => r.json())) as Record<string, unknown>;
    assert.equal(switchedRes.hasApiKey, false);

    const aiScan = (await fetch(`${baseUrl}/api/ai/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'example.com' }),
    }).then((r) => r.json())) as {
      scan: { id: string; mode: string };
      report: { findings: Array<{ fixStep: string }> };
      ai: { summary: string; toolTrace: unknown[] };
    };
    assert.equal(aiScan.scan.mode, 'ai');
    assert.equal(aiScan.report.findings[0].fixStep, 'Verify registrar lock is enabled.');
    assert.equal(aiScan.ai.toolTrace.length, 3);

    // Verify SSE streaming endpoint emits lifecycle events and done payload.
    const streamRes = await fetch(`${baseUrl}/api/ai/scan/stream`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'example.com' }),
    });
    assert.equal(streamRes.status, 200);
    assert.ok((streamRes.headers.get('content-type') ?? '').includes('text/event-stream'));
    const streamText = await streamRes.text();
    assert.ok(streamText.includes('event: start'));
    assert.ok(streamText.includes('event: tool_start'));
    assert.ok(streamText.includes('event: tool_result'));
    assert.ok(streamText.includes('event: finding'));
    assert.ok(streamText.includes('event: done'));

    const md = await fetch(`${baseUrl}/api/scans/${aiScan.scan.id}/report?format=markdown`).then((r) => r.text());
    assert.ok(md.includes('## AI Investigation Summary'));
    assert.ok(md.includes('## AI Tool Trace (Full Log)'));
    assert.ok(md.includes('**Arguments:**'));

    const jsonRes = await fetch(`${baseUrl}/api/scans/${aiScan.scan.id}/report?format=json&download=1`);
    assert.ok((jsonRes.headers.get('content-disposition') ?? '').includes('exposure-example.com.json'));
    const jsonBody = (await jsonRes.json()) as { graph?: unknown; ai?: { toolTrace: unknown[] } };
    assert.ok(jsonBody.graph);
    assert.equal(jsonBody.ai?.toolTrace.length, 3);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    store.close();
  }
});

test('first-scan OSINT profile/image extraction, SQLite persistence, and /api/osint/inspect work securely', async () => {
  const ghExtracted = extractPlatformProfile(
    'github',
    JSON.stringify({
      login: 'octocat',
      name: 'The Octocat',
      avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
      bio: 'Demo account',
      company: '@github',
      location: 'San Francisco',
      blog: 'https://github.blog',
      twitter_username: 'octocat',
      public_repos: 8,
      followers: 1000,
      following: 9,
      created_at: '2011-01-25T18:44:36Z',
    }),
    'octocat',
  );
  assert.equal(ghExtracted?.imageUrl, 'https://avatars.githubusercontent.com/u/583231?v=4');
  assert.equal(ghExtracted?.metadata?.displayName, 'The Octocat');
  assert.equal(ghExtracted?.metadata?.stats?.[0].value, 8);

  // Unsafe javascript: or private-IP avatar URLs must be stripped.
  const badAvatar = extractPlatformProfile(
    'github',
    JSON.stringify({ login: 'bad', avatar_url: 'http://127.0.0.1/evil.png' }),
    'bad',
  );
  assert.equal(badAvatar?.imageUrl, null);

  const kbExtracted = extractPlatformProfile(
    'keybase',
    JSON.stringify({
      them: [
        {
          basics: { username: 'kbuser' },
          profile: { full_name: 'KB User', bio: 'Crypto', location: 'NYC' },
          pictures: { primary: { url: 'https://s3.amazonaws.com/keybase_processed_uploads/avatar.jpg' } },
        },
      ],
    }),
    'kbuser',
  );
  assert.equal(kbExtracted?.imageUrl, 'https://s3.amazonaws.com/keybase_processed_uploads/avatar.jpg');
  assert.equal(kbExtracted?.metadata?.displayName, 'KB User');

  const htmlMeta = extractHtmlMediaMeta(
    '<html><head><title>Example Site</title><meta property="og:image" content="/og.png"><meta name="description" content="Public demo"></head><body><a href="https://github.com/example">GH</a></body></html>',
    'https://example.com/',
  );
  assert.equal(htmlMeta.pageTitle, 'Example Site');
  assert.equal(htmlMeta.ogImageUrl, 'https://example.com/og.png');
  assert.equal(htmlMeta.links[0]?.url, 'https://github.com/example');

  // Verify SQLite persists image_url and metadata_json cleanly.
  const store = new SqliteScanStore(':memory:');
  const scan = store.createScan('username', 'octocat');
  const saved = store.completeScan(scan.id, 'username', 'octocat', [
    {
      type: 'username_profile_found',
      value: 'https://github.com/octocat',
      source: 'scanner:username_github',
      confidence: 'medium',
      severity: 'low',
      status: 'open',
      platform: 'github',
      url: 'https://github.com/octocat',
      imageUrl: ghExtracted?.imageUrl,
      metadata: ghExtracted?.metadata,
    },
  ]);
  assert.equal(saved.findings[0].imageUrl, 'https://avatars.githubusercontent.com/u/583231?v=4');
  assert.equal(saved.findings[0].metadata?.location, 'San Francisco');

  const reloaded = store.getScan(scan.id);
  assert.equal(reloaded?.findings[0].imageUrl, 'https://avatars.githubusercontent.com/u/583231?v=4');
  assert.equal(reloaded?.findings[0].metadata?.displayName, 'The Octocat');

  // Verify inspectOsintEntity blocks private URLs (SSRF) and parses GitHub repos + commit emails.
  const blockedInspect = await inspectOsintEntity({ url: 'http://127.0.0.1:8080/secret' });
  assert.equal(blockedInspect.ok, false);

  const mockFetch: typeof fetch = async (input) => {
    const u = String(input);
    if (u.includes('/repos')) {
      return new Response(
        JSON.stringify([{ name: 'demo', description: 'Repo desc', language: 'TS', stargazers_count: 12, html_url: 'https://github.com/octocat/demo' }]),
        { status: 200 },
      );
    }
    if (u.includes('/events/public')) {
      return new Response(
        JSON.stringify([
          {
            type: 'PushEvent',
            repo: { name: 'octocat/demo' },
            payload: { commits: [{ author: { email: 'octo@example.com', name: 'Octo' } }] },
          },
        ]),
        { status: 200 },
      );
    }
    return new Response(
      JSON.stringify({
        login: 'octocat',
        name: 'The Octocat',
        avatar_url: 'https://avatars.githubusercontent.com/u/583231?v=4',
        blog: 'https://github.blog',
        public_repos: 1,
        followers: 10,
        following: 2,
        html_url: 'https://github.com/octocat',
      }),
      { status: 200 },
    );
  };

  const ghInspect = await inspectOsintEntity(
    { platform: 'github', url: 'https://github.com/octocat', value: 'https://github.com/octocat' },
    mockFetch,
  );
  assert.equal(ghInspect.ok, true);
  assert.equal(ghInspect.kind, 'github');
  assert.equal(ghInspect.imageUrl, 'https://avatars.githubusercontent.com/u/583231?v=4');
  assert.equal(ghInspect.emails[0]?.email, 'octo@example.com');
  assert.equal(ghInspect.repos[0]?.name, 'demo');
  assert.ok(ghInspect.pivots.some((p) => p.type === 'email' && p.value === 'octo@example.com'));

  // Verify Express POST /api/osint/inspect route rejects SSRF URL and returns 200 for valid inspect.
  const app = createInstantScanApp({
    store,
    inspector: (req) => inspectOsintEntity(req, mockFetch),
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    const badRes = await fetch(`${baseUrl}/api/osint/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data' }),
    });
    assert.equal(badRes.status, 400);

    const okRes = await fetch(`${baseUrl}/api/osint/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform: 'github', url: 'https://github.com/octocat' }),
    });
    assert.equal(okRes.status, 200);
    const body = (await okRes.json()) as { emails: Array<{ email: string }>; repos: Array<{ name: string }> };
    assert.equal(body.emails[0]?.email, 'octo@example.com');
    assert.equal(body.repos[0]?.name, 'demo');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    store.close();
  }
});
