import express, { type NextFunction, type Request, type Response } from 'express';
import { detectScanInput, type ScanInputType } from '../shared/detect';
import {
  allowLocalAiBaseUrl,
  maskApiKey,
  normalizeAiBaseUrl,
  runAiOsintAgent,
  testAiConnection,
  type AiAgentResult,
  type AiAgentStreamEvent,
} from './aiAgent';
import { runInstantAudit } from './emailAndUsername';
import { inspectOsintEntity, type OsintInspectRequest, type OsintInspectResult } from './osintInspect';
import { OSINT_TOOLS_METADATA } from './osintTools';
import {
  buildCaseGraph,
  buildCaseReport,
  buildScanGraph,
  buildScanReport,
  renderCaseHtmlDossier,
  renderCaseMarkdown,
  renderScanHtmlDossier,
  renderScanMarkdown,
} from './scanReport';
import type { AiConfigRecord, InstantFindingCandidate, ScanStore } from './store';
import type { FindingStatus } from './types';
import { discoverWaybackArchive, type WaybackDiscoveryResult } from './waybackDiscovery';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRIAGE_STATUSES = new Set<FindingStatus>(['open', 'accepted', 'fixed']);
const MAX_RISK_NOTE_LENGTH = 1000;
const MAX_MODEL_LENGTH = 160;
const MAX_API_KEY_LENGTH = 512;

export interface InstantScanAppOptions {
  store: ScanStore;
  auditor?: (type: ScanInputType, value: string) => Promise<InstantFindingCandidate[]>;
  aiRunner?: (options: {
    config: Pick<AiConfigRecord, 'baseUrl' | 'model' | 'apiKey'>;
    inputType: ScanInputType;
    inputValue: string;
    signal?: AbortSignal;
    onEvent?: (event: AiAgentStreamEvent) => void;
  }) => Promise<AiAgentResult>;
  aiTester?: (
    config: Pick<AiConfigRecord, 'baseUrl' | 'model' | 'apiKey'>,
  ) => Promise<{ ok: boolean; models: string[]; message: string }>;
  inspector?: (req: OsintInspectRequest) => Promise<OsintInspectResult>;
  waybackDiscover?: (options: {
    target: string;
    type?: 'domain' | 'username';
    limit?: number;
  }) => Promise<WaybackDiscoveryResult>;
  now?: () => Date;
}

function serializeMaskedConfig(config: AiConfigRecord | null) {
  return {
    configured: Boolean(config && config.baseUrl && config.model),
    baseUrl: config?.baseUrl ?? '',
    model: config?.model ?? '',
    hasApiKey: Boolean(config?.apiKey?.trim()),
    apiKeyPreview: config ? maskApiKey(config.apiKey) : null,
    allowLocalBaseUrl: allowLocalAiBaseUrl(),
    updatedAt: config?.updatedAt ?? null,
    toolCount: OSINT_TOOLS_METADATA.length,
  };
}

function parseForcedType(raw: unknown): ScanInputType | undefined {
  if (raw === 'domain' || raw === 'email' || raw === 'username' || raw === 'phone' || raw === 'ip') {
    return raw;
  }
  return undefined;
}

async function resolveOrCreateCaseId(
  store: ScanStore,
  rawCaseId: unknown,
  detected: { type: ScanInputType; value: string },
  startedAt: Date,
): Promise<string> {
  if (typeof rawCaseId === 'string') {
    const trimmed = rawCaseId.trim();
    if (UUID_REGEX.test(trimmed)) {
      const existing = await store.getCase(trimmed);
      if (existing) return existing.caseRecord.id;
    }
  }
  const created = await store.createCase(detected.value, detected.value, detected.type, startedAt);
  return created.id;
}

async function loadCaseDossierPayload(store: ScanStore, caseId: string, now: Date) {
  const loaded = await store.getCase(caseId);
  if (!loaded) return null;
  const report = buildCaseReport(loaded.caseRecord, loaded.scans, loaded.findings, loaded.aiRuns, now);
  const graph = buildCaseGraph(loaded.caseRecord, loaded.scans, loaded.findings);
  return {
    caseRecord: loaded.caseRecord,
    scans: loaded.scans,
    report,
    graph,
    aiRuns: loaded.aiRuns,
  };
}

export function createInstantScanApp(options: InstantScanAppOptions): express.Express {
  const {
    store,
    auditor = runInstantAudit,
    aiRunner = runAiOsintAgent,
    aiTester = testAiConnection,
    inspector = inspectOsintEntity,
    waybackDiscover = discoverWaybackArchive,
    now = () => new Date(),
  } = options;

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.get('/healthz', (_req: Request, res: Response) => {
    res.status(200).json({ status: 'ok', storage: store.backend });
  });

  app.get('/api/ai/config', async (_req: Request, res: Response) => {
    res.status(200).json(serializeMaskedConfig(await store.getAiConfig()));
  });

  app.put('/api/ai/config', async (req: Request, res: Response) => {
    const rawBaseUrl = typeof req.body?.baseUrl === 'string' ? req.body.baseUrl : '';
    const rawModel = typeof req.body?.model === 'string' ? req.body.model.trim() : '';
    const clearApiKey = req.body?.clearApiKey === true;
    const rawApiKey = typeof req.body?.apiKey === 'string' ? req.body.apiKey.trim() : undefined;

    let baseUrl: string;
    try {
      baseUrl = normalizeAiBaseUrl(rawBaseUrl);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid API base URL.' });
      return;
    }

    if (!rawModel || rawModel.length > MAX_MODEL_LENGTH) {
      res.status(400).json({ error: `Enter a valid model name (max ${MAX_MODEL_LENGTH} chars).` });
      return;
    }

    if (rawApiKey && rawApiKey.length > MAX_API_KEY_LENGTH) {
      res.status(400).json({ error: 'API key is too long.' });
      return;
    }

    const existing = await store.getAiConfig();
    let apiKeyToSave = '';
    if (clearApiKey) {
      apiKeyToSave = '';
    } else if (rawApiKey && rawApiKey.length > 0) {
      apiKeyToSave = rawApiKey;
    } else if (existing && existing.baseUrl === baseUrl) {
      // Preserve saved key only when keeping the same provider base URL.
      apiKeyToSave = existing.apiKey;
    }

    const saved = await store.saveAiConfig(baseUrl, rawModel, apiKeyToSave, now());
    res.status(200).json(serializeMaskedConfig(saved));
  });

  app.delete('/api/ai/config', async (_req: Request, res: Response) => {
    await store.deleteAiConfig();
    res.status(200).json(serializeMaskedConfig(null));
  });

  app.post('/api/ai/test', async (req: Request, res: Response) => {
    const existing = await store.getAiConfig();
    const rawBaseUrl =
      typeof req.body?.baseUrl === 'string' && req.body.baseUrl.trim()
        ? req.body.baseUrl
        : (existing?.baseUrl ?? '');
    const model =
      typeof req.body?.model === 'string' && req.body.model.trim()
        ? req.body.model.trim()
        : (existing?.model ?? '');
    const rawApiKey = typeof req.body?.apiKey === 'string' ? req.body.apiKey.trim() : '';

    let baseUrl: string;
    try {
      baseUrl = normalizeAiBaseUrl(rawBaseUrl);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid API base URL.' });
      return;
    }

    // Never forward a stored API key to a different base URL during a draft test.
    const apiKey = rawApiKey || (existing && existing.baseUrl === baseUrl ? existing.apiKey : '');
    const result = await aiTester({ baseUrl, model, apiKey });
    res.status(200).json(result);
  });

  app.get('/api/ai/tools', (_req: Request, res: Response) => {
    res.status(200).json({ tools: OSINT_TOOLS_METADATA });
  });

  // Autonomous AI OSINT investigation using registered server-side tools.
  app.post('/api/ai/scan', async (req: Request, res: Response) => {
    const config = await store.getAiConfig();
    if (!config || !config.baseUrl || !config.model) {
      res.status(400).json({
        error: 'Configure your OpenAI-compatible API base URL and model in the AI tab first.',
      });
      return;
    }

    const rawInput = typeof req.body?.input === 'string' ? req.body.input : '';
    const forcedType = parseForcedType(req.body?.type);

    let detected: { type: ScanInputType; value: string };
    try {
      detected = detectScanInput(rawInput, forcedType);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid input.' });
      return;
    }

    const startedAt = now();
    const caseId = await resolveOrCreateCaseId(store, req.body?.caseId, detected, startedAt);
    const scan = await store.createScan(detected.type, detected.value, startedAt, 'ai', caseId);

    try {
      const agentResult = await aiRunner({
        config: { baseUrl: config.baseUrl, model: config.model, apiKey: config.apiKey },
        inputType: detected.type,
        inputValue: detected.value,
      });
      const finishedAt = now();
      const result = await store.completeScan(
        scan.id,
        detected.type,
        detected.value,
        agentResult.findings,
        finishedAt,
      );
      const aiRun = await store.saveScanAiRun(
        {
          scanId: scan.id,
          model: config.model,
          baseUrl: config.baseUrl,
          summary: agentResult.summary,
          toolTrace: agentResult.toolTrace,
          steps: agentResult.steps,
        },
        finishedAt,
      );
      const report = buildScanReport(result.scan, result.findings, finishedAt);
      const graph = buildScanGraph(result.scan, result.findings);
      const caseDossier = await loadCaseDossierPayload(store, caseId, finishedAt);
      res.status(200).json({ scan: result.scan, report, graph, ai: aiRun, caseDossier });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI scan failed.';
      await store.failScan(scan.id, message, now());
      res.status(502).json({ error: message });
    }
  });

  // Live SSE streaming AI OSINT investigation.
  app.post('/api/ai/scan/stream', async (req: Request, res: Response) => {
    const config = await store.getAiConfig();
    if (!config || !config.baseUrl || !config.model) {
      res.status(400).json({
        error: 'Configure your OpenAI-compatible API base URL and model in the AI tab first.',
      });
      return;
    }

    const rawInput = typeof req.body?.input === 'string' ? req.body.input : '';
    const forcedType = parseForcedType(req.body?.type);

    let detected: { type: ScanInputType; value: string };
    try {
      detected = detectScanInput(rawInput, forcedType);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid input.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const abortController = new AbortController();
    let closed = false;
    const heartbeat = setInterval(() => {
      if (!closed && !res.writableEnded) {
        res.write(': keepalive\n\n');
      }
    }, 5000);

    res.on('close', () => {
      if (!res.writableEnded) {
        closed = true;
        clearInterval(heartbeat);
        abortController.abort();
      }
    });

    const emit = (event: string, data: unknown) => {
      if (closed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    const startedAt = now();
    const caseId = await resolveOrCreateCaseId(store, req.body?.caseId, detected, startedAt);
    const scan = await store.createScan(detected.type, detected.value, startedAt, 'ai', caseId);
    emit('start', {
      scanId: scan.id,
      caseId,
      inputType: detected.type,
      inputValue: detected.value,
      model: config.model,
      mode: 'ai',
    });

    try {
      const agentResult = await aiRunner({
        config: { baseUrl: config.baseUrl, model: config.model, apiKey: config.apiKey },
        inputType: detected.type,
        inputValue: detected.value,
        signal: abortController.signal,
        onEvent: (ev) => {
          emit(ev.type, ev);
        },
      });
      const finishedAt = now();
      const result = await store.completeScan(
        scan.id,
        detected.type,
        detected.value,
        agentResult.findings,
        finishedAt,
      );
      const aiRun = await store.saveScanAiRun(
        {
          scanId: scan.id,
          model: config.model,
          baseUrl: config.baseUrl,
          summary: agentResult.summary,
          toolTrace: agentResult.toolTrace,
          steps: agentResult.steps,
        },
        finishedAt,
      );
      const report = buildScanReport(result.scan, result.findings, finishedAt);
      const graph = buildScanGraph(result.scan, result.findings);
      const caseDossier = await loadCaseDossierPayload(store, caseId, finishedAt);
      emit('done', { scan: result.scan, report, graph, ai: aiRun, caseDossier });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI scan failed.';
      await store.failScan(scan.id, message, now());
      emit('error', { error: message });
    } finally {
      clearInterval(heartbeat);
      if (!res.writableEnded) {
        res.end();
      }
    }
  });

  // Instant built-in passive scan — no login, no target registration, no verification gate.
  app.post('/api/scan', async (req: Request, res: Response) => {
    const rawInput = typeof req.body?.input === 'string' ? req.body.input : '';
    const forcedType = parseForcedType(req.body?.type);

    let detected: { type: ScanInputType; value: string };
    try {
      detected = detectScanInput(rawInput, forcedType);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid input.' });
      return;
    }

    const startedAt = now();
    const caseId = await resolveOrCreateCaseId(store, req.body?.caseId, detected, startedAt);
    const scan = await store.createScan(detected.type, detected.value, startedAt, 'passive', caseId);

    try {
      const candidates = await auditor(detected.type, detected.value);
      const finishedAt = now();
      const result = await store.completeScan(scan.id, detected.type, detected.value, candidates, finishedAt);
      const report = buildScanReport(result.scan, result.findings, finishedAt);
      const graph = buildScanGraph(result.scan, result.findings);
      const caseDossier = await loadCaseDossierPayload(store, caseId, finishedAt);
      res.status(200).json({ scan: result.scan, report, graph, ai: null, caseDossier });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Scan failed.';
      await store.failScan(scan.id, message, now());
      res.status(500).json({ error: message });
    }
  });

  // Wayback Machine historical URL, snapshot, and leaked-file discovery for domains or usernames.
  app.post('/api/wayback/discover', async (req: Request, res: Response) => {
    const rawInput = typeof req.body?.input === 'string' ? req.body.input.trim() : '';
    const rawType = req.body?.type;
    const explicitType = rawType === 'domain' || rawType === 'username' ? rawType : undefined;
    const limitRaw = Number.parseInt(String(req.body?.limit ?? '120'), 10);
    const limit = Number.isInteger(limitRaw) ? Math.min(Math.max(limitRaw, 20), 150) : 120;

    if (!rawInput) {
      res.status(400).json({ error: 'Enter a domain or username to search Wayback Machine.' });
      return;
    }

    try {
      const result = await waybackDiscover({ target: rawInput, type: explicitType, limit });
      res.status(200).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid Wayback target.' });
    }
  });

  // Targeted passive deep-dive when a user clicks a discovered profile/image/domain/Wayback card.
  app.post('/api/osint/inspect', async (req: Request, res: Response) => {
    const platform = typeof req.body?.platform === 'string' ? req.body.platform.trim().slice(0, 64) : null;
    const inputType = parseForcedType(req.body?.inputType) ?? null;
    const value = typeof req.body?.value === 'string' ? req.body.value.trim().slice(0, 500) : null;
    const url = typeof req.body?.url === 'string' ? req.body.url.trim().slice(0, 1000) : null;

    if (!value && !url) {
      res.status(400).json({ error: 'Provide a value or public URL to inspect.' });
      return;
    }

    try {
      const result = await inspector({ platform, inputType, value, url });
      res.status(result.ok ? 200 : 400).json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Inspect failed.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/cases', async (req: Request, res: Response) => {
    const limitRaw = Number.parseInt(String(req.query.limit ?? '50'), 10);
    const limit = Number.isInteger(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 50;
    res.status(200).json({ cases: await store.listCases(limit) });
  });

  app.post('/api/cases', async (req: Request, res: Response) => {
    const rawTarget = typeof req.body?.rootTarget === 'string' ? req.body.rootTarget : '';
    const forcedType = parseForcedType(req.body?.rootType);
    let detected: { type: ScanInputType; value: string };
    try {
      detected = detectScanInput(rawTarget, forcedType);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid root target.' });
      return;
    }
    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 120) : '';
    const caseRecord = await store.createCase(rawTitle || detected.value, detected.value, detected.type, now());
    res.status(201).json({ caseRecord });
  });

  app.get('/api/cases/:id', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid case ID.' });
      return;
    }
    const payload = await loadCaseDossierPayload(store, id, now());
    if (!payload) {
      res.status(404).json({ error: 'Case dossier not found.' });
      return;
    }
    res.status(200).json(payload);
  });

  app.get('/api/cases/:id/report', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid case ID.' });
      return;
    }
    const payload = await loadCaseDossierPayload(store, id, now());
    if (!payload) {
      res.status(404).json({ error: 'Case dossier not found.' });
      return;
    }
    const format = String(req.query.format ?? '').toLowerCase();
    const download = String(req.query.download ?? '') === '1';
    const safeName = payload.caseRecord.rootTarget.replaceAll(/[^a-z0-9._-]/gi, '_');

    if (format === 'markdown') {
      const md = renderCaseMarkdown(payload.report);
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="dossier-${safeName}.md"`);
      res.status(200).send(md);
      return;
    }
    if (format === 'html') {
      const html = renderCaseHtmlDossier(payload.report);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      if (download) {
        res.setHeader('Content-Disposition', `attachment; filename="dossier-${safeName}.html"`);
      }
      res.status(200).send(html);
      return;
    }
    if (format === 'json' && download) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="dossier-${safeName}.json"`);
    }
    res.status(200).json({ ...payload.report, graph: payload.graph });
  });

  app.delete('/api/cases/:id', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid case ID.' });
      return;
    }
    const deleted = await store.deleteCase(id);
    if (!deleted) {
      res.status(404).json({ error: 'Case dossier not found.' });
      return;
    }
    res.status(204).end();
  });

  app.get('/api/scans', async (req: Request, res: Response) => {
    const limitRaw = Number.parseInt(String(req.query.limit ?? '50'), 10);
    const limit = Number.isInteger(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 50;
    res.status(200).json({ scans: await store.listScans(limit) });
  });

  app.get('/api/scans/:id', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid scan ID.' });
      return;
    }
    const found = await store.getScan(id);
    if (!found) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    const currentNow = now();
    const report = buildScanReport(found.scan, found.findings, currentNow);
    const graph = buildScanGraph(found.scan, found.findings);
    const ai = await store.getScanAiRun(id);
    const caseDossier = found.scan.caseId
      ? await loadCaseDossierPayload(store, found.scan.caseId, currentNow)
      : null;
    res.status(200).json({ scan: found.scan, report, graph, ai, caseDossier });
  });

  app.get('/api/scans/:id/report', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid scan ID.' });
      return;
    }
    const found = await store.getScan(id);
    if (!found) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    const report = buildScanReport(found.scan, found.findings, now());
    const graph = buildScanGraph(found.scan, found.findings);
    const ai = await store.getScanAiRun(id);
    const format = String(req.query.format ?? '').toLowerCase();
    const download = String(req.query.download ?? '') === '1';
    const safeName = found.scan.inputValue.replaceAll(/[^a-z0-9._-]/gi, '_');
    if (format === 'markdown') {
      const md = renderScanMarkdown(report, ai);
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="exposure-${safeName}.md"`);
      res.status(200).send(md);
      return;
    }
    if (format === 'html') {
      const html = renderScanHtmlDossier(report, ai);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      if (download) {
        res.setHeader('Content-Disposition', `attachment; filename="exposure-${safeName}.html"`);
      }
      res.status(200).send(html);
      return;
    }
    if (format === 'json' && download) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="exposure-${safeName}.json"`);
    }
    res.status(200).json({ ...report, graph, ai });
  });

  app.delete('/api/scans/:id', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid scan ID.' });
      return;
    }
    const deleted = await store.deleteScan(id);
    if (!deleted) {
      res.status(404).json({ error: 'Scan not found.' });
      return;
    }
    res.status(204).end();
  });

  app.patch('/api/findings/:id', async (req: Request, res: Response) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid finding ID.' });
      return;
    }

    const status = String(req.body?.status ?? '') as FindingStatus;
    if (!TRIAGE_STATUSES.has(status)) {
      res.status(400).json({ error: 'Status must be open, accepted, or fixed.' });
      return;
    }

    let riskNote: string | null = null;
    if (req.body?.riskNote !== undefined && req.body.riskNote !== null) {
      if (typeof req.body.riskNote !== 'string') {
        res.status(400).json({ error: 'Risk note must be text.' });
        return;
      }
      const trimmed = req.body.riskNote.trim();
      if (trimmed.length > MAX_RISK_NOTE_LENGTH) {
        res.status(400).json({ error: `Risk note must be ${MAX_RISK_NOTE_LENGTH} characters or fewer.` });
        return;
      }
      riskNote = trimmed.length > 0 ? trimmed : null;
    }

    const updated = await store.updateFindingTriage(id, status, riskNote, now());
    if (!updated) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    res.status(200).json({ finding: updated });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('Scanner error:', err instanceof Error ? err.message : err);
    res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}
