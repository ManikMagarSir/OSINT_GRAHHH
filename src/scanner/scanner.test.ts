import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { detectScanInput } from '../shared/detect';
import { allowLocalAiBaseUrl, maskApiKey, normalizeAiBaseUrl, runAiOsintAgent, seedAiConfigFromEnv } from './aiAgent';
import { createInstantScanApp } from './app';
import { extractHtmlMediaMeta, extractPlatformProfile } from './emailAndUsername';
import { inspectOsintEntity } from './osintInspect';
import { parsePhoneIntelligence } from './osintToolsAdvanced';
import {
  executeOsintTool,
  getOpenAiToolsForInput,
  isBlockedIpAddress,
  OSINT_TOOLS_METADATA,
  sanitizeExternalUrl,
} from './osintTools';
import { computeShodanFaviconHash } from './osintToolsExtended';
import {
  buildCaseGraph,
  buildCaseReport,
  buildScanGraph,
  buildScanReport,
  escHtml,
  renderCaseHtmlDossier,
  renderCaseMarkdown,
  renderScanMarkdown,
} from './scanReport';
import { PostgresScanStore, type PgClientLike, type PgPoolLike } from './postgresStore';
import { SqliteScanStore, type InstantFindingCandidate } from './sqliteStore';
import { discoverWaybackArchive, toWaybackFindingCandidates } from './waybackDiscovery';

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
          source: 'scanner:passive_dns',
          confidence: 'verified',
          severity: 'high',
          status: 'open',
          platform: null,
        },
        {
          type: 'http_csp_missing',
          value: 'example.com',
          source: 'scanner:passive_http',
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
          source: 'scanner:passive_http',
          confidence: 'verified',
          severity: 'medium',
          status: 'open',
          platform: null,
        },
        {
          type: 'http_hsts_missing',
          value: 'example.com',
          source: 'scanner:passive_http',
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
  assert.equal(OSINT_TOOLS_METADATA.length, 28);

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
    assert.equal(toolsRes.tools.length, 28);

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

test('phone detection, web scraper, open-web search, Wayback snapshot, PGP, phone OSINT, and connected graph work', async () => {
  assert.deepEqual(detectScanInput('+1 (415) 555-2671'), { type: 'phone', value: '+14155552671' });
  assert.deepEqual(detectScanInput('9841234567'), { type: 'phone', value: '9841234567' });
  assert.equal(parsePhoneIntelligence('+9779841234567')?.countryName, 'Nepal');

  const recorded: InstantFindingCandidate[] = [];
  const advMockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('person.example/about')) {
      return new Response(
        `<html><head>
          <title>Jane Doe - Notes</title>
          <meta name="google-site-verification" content="verify-abc-123" />
          <link rel="me" href="https://mastodon.social/@janedoe" />
        </head><body>
          <script>gtag('config', 'G-TEST123456');</script>
          <a href="mailto:jane@person.example">Email</a>
          <a href="tel:+14155552671">Call</a>
          <p>Reach old@archive.example or dev [at] oldcorp [dot] org</p>
          <a href="https://github.com/janedoe">GH</a>
        </body></html>`,
        { status: 200, headers: { 'content-type': 'text/html' } },
      );
    }
    if (url.includes('html.duckduckgo.com')) {
      return new Response(
        `<div class="result"><a class="result__a" href="https://directory.example/jane">Jane Doe Listing - +1-415-555-2671</a><a class="result__snippet">Contact jane@person.example at Example Co</a></div>
         <div class="result"><a class="result__a" href="https://noise.example/unrelated">Unrelated fuzzy page</a><a class="result__snippet">No matching digits here</a></div>`,
        { status: 200, headers: { 'content-type': 'text/html' } },
      );
    }
    if (url.includes('web.archive.org/cdx')) {
      return new Response(
        JSON.stringify([
          ['timestamp', 'original', 'statuscode'],
          ['20190401120000', 'https://person.example/', '200'],
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('web.archive.org/web/20190401120000id_')) {
      return new Response(
        '<html><body>Forgotten footer: legacy@person.example · +1 415-555-0199</body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } },
      );
    }
    if (url.includes('keyserver.ubuntu.com')) {
      return new Response(
        'info:1:1\npub:ABCD1234EFGH5678:1:4096:1577836800::\nuid:Jane%20Doe%20%3Clegacy%40oldcorp.org%3E:1577836800::\n',
        { status: 200, headers: { 'content-type': 'text/plain' } },
      );
    }
    if (url.includes('hacker-news.firebaseio.com/v0/user/')) {
      return new Response(
        JSON.stringify({ id: 'janedoe', karma: 420, created: 1600000000, about: 'Founder at person.example (jane@person.example)', submitted: [101] }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('hacker-news.firebaseio.com/v0/item/101')) {
      return new Response(
        JSON.stringify({ id: 101, type: 'story', title: 'Show HN: My Tool', url: 'https://person.example/tool', time: 1700000000 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('not found', { status: 404 });
  };

  const scraped = await executeOsintTool(
    'web_scraper_extract',
    { url: 'https://person.example/about' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: advMockFetch },
  );
  assert.equal(scraped.ok, true);
  assert.ok((scraped.data.emails as string[]).includes('jane@person.example'));
  assert.ok((scraped.data.emails as string[]).includes('dev@oldcorp.org'));
  assert.ok((scraped.data.phones as string[]).includes('+14155552671'));
  assert.ok((scraped.data.trackerIds as string[]).includes('G-TEST123456'));

  const waybackSnap = await executeOsintTool(
    'wayback_page_snapshot',
    { url: 'https://person.example/' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: advMockFetch },
  );
  assert.equal(waybackSnap.ok, true);
  assert.ok((waybackSnap.data.emails as string[]).includes('legacy@person.example'));

  const pgpRes = await executeOsintTool(
    'pgp_keyserver_lookup',
    { query: 'legacy@oldcorp.org' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: advMockFetch },
  );
  assert.equal(pgpRes.ok, true);
  assert.equal((pgpRes.data.emails as string[])[0], 'legacy@oldcorp.org');

  const phoneRes = await executeOsintTool(
    'phone_osint_lookup',
    { phone: '+1 (415) 555-2671' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: advMockFetch },
  );
  assert.equal(phoneRes.ok, true);
  assert.ok((phoneRes.data.linkedDomains as string[]).includes('directory.example'));
  assert.ok(!(phoneRes.data.linkedDomains as string[]).includes('noise.example'));
  assert.ok((phoneRes.data.linkedEmails as string[]).includes('jane@person.example'));

  const hnRes = await executeOsintTool(
    'hackernews_osint_lookup',
    { username: 'janedoe' },
    { recordFinding: (c) => recorded.push(c), fetchImpl: advMockFetch },
  );
  assert.equal(hnRes.ok, true);
  assert.equal((hnRes.data.aboutEmails as string[])[0], 'jane@person.example');

  // Verify SQLite persists phone scans + connected graph creates secondary nodes.
  const store = new SqliteScanStore(':memory:');
  const phoneScan = store.createScan('phone', '+14155552671', new Date(), 'ai');
  const saved = store.completeScan(phoneScan.id, 'phone', '+14155552671', [
    {
      type: 'phone_web_mention',
      value: 'https://directory.example/jane',
      source: 'ai:agent',
      confidence: 'high',
      severity: 'medium',
      status: 'open',
      platform: 'directory.example',
      url: 'https://directory.example/jane',
      metadata: {
        emails: ['jane@person.example'],
        links: [{ label: 'Site', url: 'https://person.example/' }],
      },
    },
  ]);
  const graph = buildScanGraph(saved.scan, saved.findings);
  assert.ok(graph.nodes.some((n) => n.id === 'entity:email:jane@person.example'));
  assert.ok(graph.nodes.some((n) => n.sublabel === 'person.example'));
  store.close();
});

test('Wayback Machine discovery handles domain & username archives, leaked files, unknown errors, and snapshot inspect', async () => {
  const wbFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('*.example.com')) {
      return new Response(
        JSON.stringify([
          ['original', 'timestamp', 'statuscode', 'mimetype'],
          ['https://example.com/.env', '20240501120000', '200', 'text/plain'],
          ['https://example.com/db/dump.sql', '20230315080000', '200', 'application/sql'],
          ['https://example.com/about.html', '20250101000000', '200', 'text/html'],
          ['http://127.0.0.1/internal', '20250101000000', '200', 'text/plain'],
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('github.com%2Foctocat%2F*') || url.includes('github.com/octocat')) {
      return new Response(
        JSON.stringify([
          ['original', 'timestamp', 'statuscode', 'mimetype'],
          ['https://github.com/octocat/.env.local', '20220202101010', '200', 'text/plain'],
          ['https://github.com/octocat/notes', '20210101000000', '200', 'text/html'],
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('web.archive.org/cdx') && url.includes('ratelimit.example')) {
      return new Response('Too many requests', { status: 429 });
    }
    if (url.includes('web.archive.org/cdx')) {
      return new Response(JSON.stringify([['original', 'timestamp', 'statuscode', 'mimetype']]), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.includes('web.archive.org/web/20250101000000id_/https://example.com/about.html')) {
      return new Response(
        '<html><title>Legacy About</title><body>Contact oldowner@example.com</body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } },
      );
    }
    return new Response('not found', { status: 404 });
  };

  // Domain discovery classifies leaks vs snapshots and drops private IPs.
  const domWb = await discoverWaybackArchive({ target: 'example.com', type: 'domain', fetchImpl: wbFetch });
  assert.equal(domWb.status, 'ok');
  assert.equal(domWb.totalReturned, 3);
  assert.equal(domWb.leakedCount, 2);
  assert.equal(domWb.snapshotCount, 1);
  assert.equal(domWb.leakedFiles[0].snapshotUrl, 'https://web.archive.org/web/20240501120000/https://example.com/.env');

  const domCandidates = toWaybackFindingCandidates(domWb);
  assert.equal(domCandidates.filter((c) => c.type === 'wayback_leaked_file').length, 2);
  assert.equal(domCandidates.filter((c) => c.type === 'wayback_archived_page').length, 1);

  // Username discovery across public prefixes finds leaked files and historical snapshots.
  const userWb = await discoverWaybackArchive({ target: '@octocat', type: 'username', fetchImpl: wbFetch });
  assert.equal(userWb.status, 'ok');
  assert.equal(userWb.target, 'octocat');
  assert.equal(userWb.leakedCount, 1);
  assert.equal(userWb.snapshotCount, 1);

  // AI tool accepts username too.
  const userTool = await executeOsintTool(
    'wayback_archive_lookup',
    { username: 'octocat' },
    { recordFinding: () => {}, fetchImpl: wbFetch },
  );
  assert.equal(userTool.ok, true);
  assert.equal(userTool.data.targetType, 'username');
  assert.equal(userTool.data.leakedCount, 1);

  // HTTP 429 reports status: 'unknown' honestly.
  const rateLimited = await discoverWaybackArchive({ target: 'ratelimit.example', type: 'domain', fetchImpl: wbFetch });
  assert.equal(rateLimited.status, 'unknown');
  assert.equal(toWaybackFindingCandidates(rateLimited)[0]?.status, 'unknown');

  // Snapshot inspection parses Wayback snapshot URL directly.
  const snapInspect = await inspectOsintEntity(
    {
      platform: 'wayback',
      value: 'https://example.com/about.html',
      url: 'https://web.archive.org/web/20250101000000/https://example.com/about.html',
    },
    wbFetch,
  );
  assert.equal(snapInspect.ok, true);
  assert.equal(snapInspect.kind, 'wayback');
  assert.equal(snapInspect.emails[0]?.email, 'oldowner@example.com');

  // Express API /api/wayback/discover rejects private IPs and serves valid discovery.
  const store = new SqliteScanStore(':memory:');
  const app = createInstantScanApp({
    store,
    waybackDiscover: (opts) => discoverWaybackArchive({ ...opts, fetchImpl: wbFetch }),
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    const blocked = await fetch(`${baseUrl}/api/wayback/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: '127.0.0.1' }),
    });
    assert.equal(blocked.status, 400);

    const ok = await fetch(`${baseUrl}/api/wayback/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'octocat', type: 'username' }),
    });
    assert.equal(ok.status, 200);
    const body = (await ok.json()) as { targetType: string; leakedCount: number };
    assert.equal(body.targetType, 'username');
    assert.equal(body.leakedCount, 1);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    store.close();
  }
});

test('PostgresScanStore uses strictly parameterized queries, transactions, and keeps rescan diffs + AI config', async () => {
  // Lightweight in-memory mock implementing pg Pool query semantics for parameterized SQL verification.
  const cases: Array<Record<string, unknown>> = [];
  const scans: Array<Record<string, unknown>> = [];
  const findings: Array<Record<string, unknown>> = [];
  const aiConfigs: Array<Record<string, unknown>> = [];
  const aiRuns: Array<Record<string, unknown>> = [];
  const recordedQueries: Array<{ text: string; params: readonly unknown[] | undefined }> = [];

  const execSql = async (text: string, params?: readonly unknown[]) => {
    recordedQueries.push({ text, params });
    const sql = text.replace(/\s+/g, ' ').trim();
    if (sql.startsWith('CREATE TABLE') || sql.startsWith('ALTER TABLE') || sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') {
      return { rows: [], rowCount: 0, command: 'OK', oid: 0, fields: [] };
    }
    if (sql.startsWith('INSERT INTO cases')) {
      const [id, title, rootTarget, rootType, createdAt, updatedAt] = params as string[];
      cases.push({ id, title, root_target: rootTarget, root_type: rootType, created_at: createdAt, updated_at: updatedAt });
      return { rows: [], rowCount: 1, command: 'INSERT', oid: 0, fields: [] };
    }
    if (sql.startsWith('UPDATE cases SET updated_at')) {
      const [updatedAt, id] = params as string[];
      const row = cases.find((c) => c.id === id);
      if (row) row.updated_at = updatedAt;
      return { rows: [], rowCount: row ? 1 : 0, command: 'UPDATE', oid: 0, fields: [] };
    }
    if (sql.startsWith('INSERT INTO scans')) {
      const [id, caseId, inputValue, inputType, mode, startedAt] = params as Array<string | null>;
      scans.push({
        id,
        case_id: caseId,
        input_value: inputValue,
        input_type: inputType,
        mode,
        status: 'running',
        summary_json: null,
        error: null,
        started_at: startedAt,
        finished_at: null,
      });
      return { rows: [], rowCount: 1, command: 'INSERT', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT id FROM scans WHERE input_type')) {
      const [inputType, inputValue, excludeId] = params as string[];
      const match = scans
        .filter(
          (s) =>
            s.input_type === inputType &&
            s.input_value === inputValue &&
            s.status === 'completed' &&
            s.id !== excludeId,
        )
        .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)))[0];
      return { rows: match ? [{ id: match.id }] : [], rowCount: match ? 1 : 0, command: 'SELECT', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT * FROM findings WHERE scan_id = $1')) {
      const [scanId] = params as string[];
      const rows = findings.filter((f) => f.scan_id === scanId);
      return { rows, rowCount: rows.length, command: 'SELECT', oid: 0, fields: [] };
    }
    if (sql.startsWith('INSERT INTO findings')) {
      const [
        id, scanId, inputValue, inputType, type, value, source,
        confidence, severity, status, platform, url, imageUrl, metadataJson,
        evidence, fixStep, riskNote, firstSeen, lastSeen, updatedAt,
      ] = params as unknown[];
      findings.push({
        id, scan_id: scanId, input_value: inputValue, input_type: inputType, type, value, source,
        confidence, severity, status, platform, url, image_url: imageUrl, metadata_json: metadataJson,
        evidence, fix_step: fixStep, risk_note: riskNote, first_seen: firstSeen, last_seen: lastSeen, updated_at: updatedAt,
      });
      return { rows: [], rowCount: 1, command: 'INSERT', oid: 0, fields: [] };
    }
    if (sql.startsWith("UPDATE scans SET status = 'completed'")) {
      const [summaryJson, finishedAt, id] = params as string[];
      const row = scans.find((s) => s.id === id)!;
      row.status = 'completed';
      row.summary_json = summaryJson;
      row.finished_at = finishedAt;
      return { rows: [row], rowCount: 1, command: 'UPDATE', oid: 0, fields: [] };
    }
    if (sql.startsWith('UPDATE findings SET status = $1')) {
      const [status, riskNote, updatedAt, id] = params as [string, string | null, string, string];
      const row = findings.find((f) => f.id === id);
      if (!row) return { rows: [], rowCount: 0, command: 'UPDATE', oid: 0, fields: [] };
      row.status = status;
      row.risk_note = riskNote;
      row.updated_at = updatedAt;
      return { rows: [row], rowCount: 1, command: 'UPDATE', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT * FROM scans ORDER BY')) {
      const [limit] = params as [number];
      const rows = [...scans]
        .sort((a, b) => String(b.started_at).localeCompare(String(a.started_at)))
        .slice(0, limit);
      return { rows, rowCount: rows.length, command: 'SELECT', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT * FROM scans WHERE id = $1')) {
      const [id] = params as [string];
      const row = scans.find((s) => s.id === id);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0, command: 'SELECT', oid: 0, fields: [] };
    }
    if (sql.startsWith('INSERT INTO ai_config')) {
      const [baseUrl, model, apiKey, updatedAt] = params as string[];
      aiConfigs.splice(0, aiConfigs.length, { id: 'default', base_url: baseUrl, model, api_key: apiKey, updated_at: updatedAt });
      return { rows: [], rowCount: 1, command: 'INSERT', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT base_url, model, api_key, updated_at FROM ai_config')) {
      return { rows: [...aiConfigs], rowCount: aiConfigs.length, command: 'SELECT', oid: 0, fields: [] };
    }
    if (sql.startsWith('INSERT INTO scan_ai_runs')) {
      const [scanId, model, baseUrl, summary, toolCallsJson, steps, createdAt] = params as unknown[];
      aiRuns.push({ scan_id: scanId, model, base_url: baseUrl, summary, tool_calls_json: toolCallsJson, steps, created_at: createdAt });
      return { rows: [], rowCount: 1, command: 'INSERT', oid: 0, fields: [] };
    }
    if (sql.startsWith('SELECT * FROM scan_ai_runs')) {
      const [scanId] = params as [string];
      const row = aiRuns.find((r) => r.scan_id === scanId);
      return { rows: row ? [row] : [], rowCount: row ? 1 : 0, command: 'SELECT', oid: 0, fields: [] };
    }
    return { rows: [], rowCount: 0, command: 'OK', oid: 0, fields: [] };
  };

  const mockPool: PgPoolLike = {
    query: execSql as PgPoolLike['query'],
    connect: async (): Promise<PgClientLike> => ({
      query: execSql as PgClientLike['query'],
      release: () => {},
    }),
    end: async () => {},
  };

  const pgStore = new PostgresScanStore(mockPool, 1, 0);
  await pgStore.init();
  assert.equal(pgStore.backend, 'postgres');

  const scan1 = await pgStore.createScan('domain', 'pgtest.example', new Date('2026-12-30T10:00:00Z'));
  const done1 = await pgStore.completeScan(scan1.id, 'domain', 'pgtest.example', [
    {
      type: 'wayback_leaked_file',
      value: 'https://pgtest.example/.env',
      source: 'scanner:wayback_cdx',
      confidence: 'medium',
      severity: 'high',
      status: 'open',
      platform: 'wayback',
    },
  ]);
  assert.deepEqual(done1.summary, { totalCount: 1, newCount: 1, persistedCount: 0, resolvedCount: 0 });
  await pgStore.updateFindingTriage(done1.findings[0].id, 'accepted', 'False positive rotated');

  const scan2 = await pgStore.createScan('domain', 'pgtest.example', new Date('2026-12-30T11:00:00Z'));
  const done2 = await pgStore.completeScan(scan2.id, 'domain', 'pgtest.example', [
    {
      type: 'wayback_leaked_file',
      value: 'https://pgtest.example/.env',
      source: 'scanner:wayback_cdx',
      confidence: 'medium',
      severity: 'high',
      status: 'open',
      platform: 'wayback',
    },
  ]);
  assert.equal(done2.findings[0].status, 'accepted');
  assert.equal(done2.findings[0].riskNote, 'False positive rotated');
  assert.equal((await pgStore.listScans()).length, 2);

  // Confirm user input never appeared verbatim in SQL text (all parameterized via $1, $2...).
  assert.equal(recordedQueries.some((q) => q.text.includes('pgtest.example') || q.text.includes('False positive')), false);

  // Verify Express /healthz reports postgres storage backend.
  const app = createInstantScanApp({ store: pgStore });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  try {
    const health = (await fetch(`http://127.0.0.1:${addr.port}/healthz`).then((r) => r.json())) as { storage: string };
    assert.equal(health.storage, 'postgres');
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    await pgStore.close();
  }
});

test('plug-and-play local AI defaults, Docker host support, and optional env seeding work safely', async () => {
  const prevFlag = process.env.ALLOW_LOCAL_AI_BASE_URL;
  delete process.env.ALLOW_LOCAL_AI_BASE_URL;
  try {
    assert.equal(allowLocalAiBaseUrl(), true);
    assert.equal(normalizeAiBaseUrl('http://127.0.0.1:11434/v1'), 'http://127.0.0.1:11434/v1');
    assert.equal(normalizeAiBaseUrl('http://host.docker.internal:11434/v1'), 'http://host.docker.internal:11434/v1');
    assert.throws(() => normalizeAiBaseUrl('http://metadata.google.internal/v1'));
    assert.throws(() => normalizeAiBaseUrl('http://169.254.169.254/latest'));

    process.env.ALLOW_LOCAL_AI_BASE_URL = 'false';
    assert.equal(allowLocalAiBaseUrl(), false);
    assert.throws(() => normalizeAiBaseUrl('http://host.docker.internal:11434/v1'));
  } finally {
    if (prevFlag === undefined) {
      delete process.env.ALLOW_LOCAL_AI_BASE_URL;
    } else {
      process.env.ALLOW_LOCAL_AI_BASE_URL = prevFlag;
    }
  }

  const store = new SqliteScanStore(':memory:');
  try {
    assert.equal(await seedAiConfigFromEnv(store, {}), false);
    const seeded = await seedAiConfigFromEnv(store, {
      AI_BASE_URL: 'http://127.0.0.1:11434/v1/',
      AI_MODEL: 'llama3.2',
    });
    assert.equal(seeded, true);
    const cfg = store.getAiConfig();
    assert.equal(cfg?.baseUrl, 'http://127.0.0.1:11434/v1');
    assert.equal(cfg?.model, 'llama3.2');

    // Never overwrite user-saved config on subsequent restarts.
    const overwritten = await seedAiConfigFromEnv(store, {
      AI_BASE_URL: 'https://api.openai.com/v1',
      AI_MODEL: 'gpt-4.1-mini',
    });
    assert.equal(overwritten, false);
    assert.equal(store.getAiConfig()?.model, 'llama3.2');
  } finally {
    store.close();
  }
});

test('Public IP detection, extended OSINT tools, unified Case Dossiers, auto-merged graph, and HTML/PDF export work', async () => {
  // IP detection and SSRF blocking
  assert.deepEqual(detectScanInput('8.8.8.8'), { type: 'ip', value: '8.8.8.8' });
  assert.deepEqual(detectScanInput('2606:4700:4700::1111'), { type: 'ip', value: '2606:4700:4700::1111' });
  assert.throws(() => detectScanInput('100.64.0.1')); // CGNAT blocked
  assert.throws(() => detectScanInput('fe80::1')); // IPv6 link-local blocked
  assert.throws(() => detectScanInput('0.0.0.0'));

  // Shodan MurmurHash3 favicon hash deterministic output
  const fav = computeShodanFaviconHash(Buffer.from('demo-favicon-bytes'));
  assert.equal(typeof fav.shodanHash, 'number');
  assert.equal(fav.sha256.length, 64);

  // Headless browser SSRF block
  const jsBlocked = await executeOsintTool(
    'js_rendered_scrape',
    { url: 'http://127.0.0.1:3000/admin' },
    { recordFinding: () => {} },
  );
  assert.equal(jsBlocked.ok, false);

  const extFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('ipwho.is')) {
      return new Response(
        JSON.stringify({
          success: true,
          country: 'United States',
          city: 'Mountain View',
          connection: { asn: 15169, org: 'Google LLC', isp: 'Google LLC' },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('rdap.org/ip/')) {
      return new Response(
        JSON.stringify({ handle: 'NET-8-8-8-0-1', name: 'LVLT-GOGL-8-8-8', country: 'US' }),
        { status: 200, headers: { 'content-type': 'application/rdap+json' } },
      );
    }
    if (url.includes('internetdb.shodan.io')) {
      return new Response(
        JSON.stringify({ ports: [53, 443], cpes: ['cpe:/a:google:dns'], hostnames: ['dns.google'], vulns: ['CVE-2025-1234'] }),
        { status: 200 },
      );
    }
    if (url.includes('xposedornot.com')) {
      return new Response(
        JSON.stringify({
          ExposedBreaches: {
            breaches_details: [{ breach: 'ExampleBreach', xposed_date: '2023', xposed_data: 'Email addresses' }],
          },
        }),
        { status: 200 },
      );
    }
    if (url.includes('haveibeenpwned.com/api/v3/breaches')) {
      return new Response(
        JSON.stringify([{ Name: 'ExampleCorpBreach', Domain: 'example.com', BreachDate: '2022-06-01', DataClasses: ['Emails'] }]),
        { status: 200 },
      );
    }
    if (url.includes('html.duckduckgo.com')) {
      return new Response(
        `<div class="result"><a class="result__a" href="https://pastebin.com/AbCd1234">Leaked notes example.com</a><a class="result__snippet">alice@example.com mentioned</a></div>`,
        { status: 200 },
      );
    }
    return new Response('not found', { status: 404 });
  };

  const ipRes = await executeOsintTool(
    'ip_osint_lookup',
    { ip: '8.8.8.8' },
    { recordFinding: () => {}, fetchImpl: extFetch },
  );
  assert.equal(ipRes.ok, true);
  const ipShodan = ipRes.data.shodan as { ports: number[]; vulns: string[] };
  assert.deepEqual(ipShodan.ports, [53, 443]);
  assert.deepEqual(ipShodan.vulns, ['CVE-2025-1234']);

  const breachRes = await executeOsintTool(
    'breach_and_paste_lookup',
    { target: 'alice@example.com' },
    { recordFinding: () => {}, fetchImpl: extFetch },
  );
  assert.equal(breachRes.ok, true);
  assert.equal((breachRes.data.breaches as Array<{ name: string }>)[0]?.name, 'ExampleBreach');
  assert.equal((breachRes.data.pasteHits as Array<{ site: string }>)[0]?.site, 'pastebin.com');

  // Verify Unified Case Dossier persistence, auto-merging graph, HTML escaping, and HTTP endpoints
  const store = new SqliteScanStore(':memory:');
  const app = createInstantScanApp({
    store,
    auditor: async (type, value) => {
      if (type === 'domain') {
        return [
          {
            type: 'dns_a',
            value: '8.8.8.8',
            source: 'scanner:dns',
            confidence: 'verified',
            severity: 'info',
            status: 'open',
            platform: null,
            metadata: { emails: ['sec@example.com'] },
          },
          {
            type: 'domain_site_profile',
            value: '<script>alert(1)</script>',
            source: 'scanner:http',
            confidence: 'verified',
            severity: 'info',
            status: 'open',
            platform: 'website',
          },
        ];
      }
      return [
        {
          type: 'ip_open_ports',
          value: '443',
          source: 'scanner:shodan',
          confidence: 'verified',
          severity: 'medium',
          status: 'open',
          platform: 'shodan',
        },
      ];
    },
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // Root domain scan auto-creates a Case Dossier
    const first = (await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: 'example.com' }),
    }).then((r) => r.json())) as {
      scan: { id: string; caseId: string };
      caseDossier: { caseRecord: { id: string }; report: { targetsCount: number } };
    };
    assert.ok(first.scan.caseId);
    assert.equal(first.caseDossier.report.targetsCount, 1);

    // Pivoted IP scan attaches to the SAME caseId and auto-merges target hubs
    const pivoted = (await fetch(`${baseUrl}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ input: '8.8.8.8', caseId: first.scan.caseId }),
    }).then((r) => r.json())) as {
      scan: { caseId: string };
      caseDossier: {
        report: { targetsCount: number; scansCount: number };
        graph: { nodes: Array<{ id: string; kind: string }>; edges: Array<{ from: string; to: string }> };
      };
    };
    assert.equal(pivoted.scan.caseId, first.scan.caseId);
    assert.equal(pivoted.caseDossier.report.targetsCount, 2);
    assert.equal(pivoted.caseDossier.report.scansCount, 2);
    const targetNodes = pivoted.caseDossier.graph.nodes.filter((n) => n.kind === 'target');
    assert.equal(targetNodes.length, 2);
    // dns_a: 8.8.8.8 auto-connects example.com hub directly to 8.8.8.8 hub!
    assert.ok(
      pivoted.caseDossier.graph.edges.some(
        (e) => e.from === 'target:example.com' && e.to === 'target:8.8.8.8',
      ),
    );

    // HTML Dossier export escapes untrusted script tags cleanly
    const htmlRes = await fetch(`${baseUrl}/api/cases/${first.scan.caseId}/report?format=html`);
    assert.equal(htmlRes.status, 200);
    const htmlBody = await htmlRes.text();
    assert.equal(htmlBody.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlBody.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.equal(escHtml('<img onerror=x>'), '&lt;img onerror=x&gt;');

    const mdRes = await fetch(`${baseUrl}/api/cases/${first.scan.caseId}/report?format=markdown`);
    assert.equal(mdRes.status, 200);
    const mdText = await mdRes.text();
    assert.ok(mdText.includes('# Case Dossier: example.com'));
    assert.ok(mdText.includes('| 8.8.8.8 | ip | 1 |'));

    const casesList = (await fetch(`${baseUrl}/api/cases`).then((r) => r.json())) as {
      cases: Array<{ id: string; targetCount: number }>;
    };
    assert.equal(casesList.cases.length, 1);
    assert.equal(casesList.cases[0].targetCount, 2);

    // Also test pure buildCaseReport / buildCaseGraph / renderCaseMarkdown / renderCaseHtmlDossier
    const loaded = store.getCase(first.scan.caseId)!;
    const pureReport = buildCaseReport(loaded.caseRecord, loaded.scans, loaded.findings, loaded.aiRuns);
    const pureGraph = buildCaseGraph(loaded.caseRecord, loaded.scans, loaded.findings);
    assert.equal(pureReport.targetsCount, 2);
    assert.ok(pureGraph.nodes.some((n) => n.id === 'target:8.8.8.8'));
    assert.ok(renderCaseMarkdown(pureReport).includes('Linked Targets'));
    assert.ok(renderCaseHtmlDossier(pureReport).includes('Exposure Audit — Case Dossier'));
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    store.close();
  }
});

test('OSINT tools normalize parameter aliases and survive partial upstream/HTML/WAF failures', async () => {
  const recorded: InstantFindingCandidate[] = [];
  const flakyFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('crt.sh')) {
      return new Response('<html><body>502 Bad Gateway</body></html>', { status: 200 });
    }
    if (url.includes('rdap.org/domain/')) {
      return new Response(
        JSON.stringify({ ldhName: 'example.com', status: ['active'], events: [] }),
        { status: 200 },
      );
    }
    if (url.includes('api.github.com/users/octocat/repos')) {
      throw new Error('upstream timeout');
    }
    if (url.includes('api.github.com/users/octocat/events/public')) {
      return new Response('rate limit', { status: 403 });
    }
    if (url.includes('api.github.com/users/octocat/gists')) {
      throw new Error('gists timeout');
    }
    if (url.includes('api.github.com/users/octocat/orgs')) {
      return new Response(JSON.stringify([{ login: 'github', description: 'GitHub org' }]), { status: 200 });
    }
    if (url.includes('api.github.com/users/octocat')) {
      return new Response(
        JSON.stringify({ login: 'octocat', public_repos: 8, followers: 100, html_url: 'https://github.com/octocat' }),
        { status: 200 },
      );
    }
    if (url.includes('registry.npmjs.org')) {
      return new Response(
        JSON.stringify({
          objects: [{ package: { name: 'demo-pkg', version: '1.0.0', publisher: { email: 'dev@example.com' } } }],
        }),
        { status: 200 },
      );
    }
    if (url.includes('pypi.org/user/')) {
      throw new Error('pypi reset');
    }
    if (url.includes('keybase.io') || url.includes('mastodon.social')) {
      return new Response('<html>temporary edge html</html>', { status: 200 });
    }
    if (url.includes('waf-blocked.example')) {
      return new Response('<html><title>Just a moment...</title>Cloudflare attention required</html>', { status: 403 });
    }
    if (url.includes('example.com')) {
      return new Response('<html><title>Example Home</title><body><a href="mailto:hi@example.com">Mail</a></body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    }
    return new Response('not found', { status: 404 });
  };

  // Alias coercion: url -> domain, target -> domain, profile URL -> username, domain -> url.
  const rdapAlias = await executeOsintTool(
    'rdap_lookup',
    { url: 'https://example.com/about' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(rdapAlias.ok, true);
  assert.equal(rdapAlias.data.domain, 'example.com');

  const scrapeAlias = await executeOsintTool(
    'web_scraper_extract',
    { domain: 'example.com' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(scrapeAlias.ok, true);
  assert.ok((scrapeAlias.data.emails as string[]).includes('hi@example.com'));

  // Cloudflare/WAF block detection marks status: 'unknown' honestly.
  const wafBlocked = await executeOsintTool(
    'web_scraper_extract',
    { url: 'https://waf-blocked.example/' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(wafBlocked.ok, false);
  assert.equal(wafBlocked.data.status, 'unknown');
  assert.equal(wafBlocked.data.blockedByWaf, true);

  // HTML 200 from crt.sh or Keybase/Mastodon never crashes JSON.parse.
  const crtHtml = await executeOsintTool(
    'subdomain_crt_lookup',
    { target: 'example.com' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(crtHtml.ok, false);
  assert.equal(crtHtml.data.status, 'unknown');

  const kbHtml = await executeOsintTool(
    'keybase_and_fediverse_lookup',
    { username: '@octocat' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(kbHtml.ok, true);
  assert.equal(kbHtml.data.mastodon, null);

  // Partial Promise.allSettled resilience in GitHub and npm/PyPI lookups.
  const ghPartial = await executeOsintTool(
    'github_osint_lookup',
    { target: 'https://github.com/octocat' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(ghPartial.ok, true);
  assert.equal((ghPartial.data.profile as { login: string }).login, 'octocat');

  const ghDeepPartial = await executeOsintTool(
    'github_deep_search',
    { username: '@octocat' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(ghDeepPartial.ok, true);
  assert.equal((ghDeepPartial.data.orgs as Array<{ login: string }>)[0]?.login, 'github');

  const npmPartial = await executeOsintTool(
    'npm_pypi_osint',
    { username: '@octocat' },
    { recordFinding: () => {}, fetchImpl: flakyFetch },
  );
  assert.equal(npmPartial.ok, true);
  assert.equal((npmPartial.data.npmPackages as Array<{ name: string }>)[0]?.name, 'demo-pkg');
  assert.equal(npmPartial.data.pypiProfileStatus, 'unknown');

  // record_finding coerces severity/status aliases and stringified metadata JSON.
  const recAlias = await executeOsintTool(
    'record_finding',
    {
      type: 'email_exposed',
      value: 'hi@example.com',
      severity: 'warning',
      status: 'confirmed',
      metadata: JSON.stringify({ emails: ['hi@example.com'], links: ['https://example.com'] }),
    },
    { recordFinding: (c) => recorded.push(c) },
  );
  assert.equal(recAlias.ok, true);
  assert.equal(recorded[0].severity, 'medium');
  assert.equal(recorded[0].status, 'open');
  assert.equal(recorded[0].metadata?.links?.[0]?.url, 'https://example.com/');
});

test('runAiOsintAgent scopes tools per input, retries transient 429/temperature errors, and saves final-step findings', async () => {
  const domainTools = getOpenAiToolsForInput('domain').map((t) => t.function.name);
  const phoneTools = getOpenAiToolsForInput('phone').map((t) => t.function.name);
  assert.ok(domainTools.includes('dns_lookup'));
  assert.ok(domainTools.includes('record_finding'));
  assert.equal(domainTools.includes('phone_osint_lookup'), false);
  assert.ok(phoneTools.includes('phone_osint_lookup'));
  assert.ok(phoneTools.includes('record_finding'));
  assert.ok(phoneTools.length < OSINT_TOOLS_METADATA.length);

  let llmCall = 0;
  let capturedPrompt = '';
  const resilientLlmFetch: typeof fetch = async (_url, init) => {
    llmCall += 1;
    const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
      temperature?: number;
      messages?: Array<{ role: string; content: string | null }>;
    };
    if (llmCall === 1) {
      capturedPrompt = reqBody.messages?.[0]?.content ?? '';
      return new Response(JSON.stringify({ error: { message: 'Unsupported parameter: temperature' } }), { status: 400 });
    }
    if (llmCall === 2) {
      assert.equal('temperature' in reqBody, false);
      return new Response(JSON.stringify({ error: { message: 'Rate limited' } }), { status: 429 });
    }
    if (llmCall === 3) {
      // Returns tool call with object-typed arguments and omitted id.
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    type: 'function',
                    function: { name: 'rdap_lookup', arguments: { domain: 'example.com' } },
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (llmCall === 4) {
      // Model tries to stop without calling record_finding -> agent nudges it once.
      return new Response(
        JSON.stringify({
          choices: [{ message: { role: 'assistant', content: 'Looks good.' } }],
        }),
        { status: 200 },
      );
    }
    // Step 3 (final allowed step with maxSteps=3): model emits record_finding on final turn!
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              role: 'assistant',
              content: 'Domain example.com registered.',
              tool_calls: [
                {
                  id: 'call_final',
                  type: 'function',
                  function: {
                    name: 'record_finding',
                    arguments: JSON.stringify({
                      type: 'domain_registered',
                      value: 'example.com',
                      severity: 'info',
                      status: 'open',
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
  };

  const toolFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ ldhName: 'example.com', status: ['active'] }), { status: 200 });

  const result = await runAiOsintAgent({
    config: { baseUrl: 'https://api.example-llm.test/v1', model: 'reasoning-model', apiKey: 'sk-test' },
    inputType: 'domain',
    inputValue: 'example.com',
    maxSteps: 3,
    fetchImpl: resilientLlmFetch,
    toolFetchImpl: toolFetch,
  });

  assert.ok(capturedPrompt.includes('Passive public OSINT ONLY'));
  assert.equal(llmCall, 5);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].type, 'domain_registered');
  assert.ok(result.toolTrace.some((t) => t.tool === 'rdap_lookup' && t.ok));
  assert.ok(result.toolTrace.some((t) => t.tool === 'record_finding' && t.ok));
});



