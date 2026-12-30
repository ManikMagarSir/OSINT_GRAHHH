import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createInstantScanApp } from './src/scanner/app';
import { seedAiConfigFromEnv } from './src/scanner/aiAgent';
import { PostgresScanStore } from './src/scanner/postgresStore';
import { SqliteScanStore } from './src/scanner/sqliteStore';
import type { ScanStore } from './src/scanner/store';

async function start(): Promise<void> {
  const port = Number.parseInt(process.env.PORT || '3000', 10);
  const isProd = process.env.NODE_ENV === 'production';
  const host = process.env.BIND_HOST?.trim() || '0.0.0.0';
  const databaseUrl = process.env.DATABASE_URL?.trim();
  const dbPath = process.env.SQLITE_PATH?.trim() || path.resolve('.data/exposure-audit.sqlite');

  const store: ScanStore = databaseUrl
    ? new PostgresScanStore(databaseUrl)
    : new SqliteScanStore(dbPath);
  await store.init();
  await seedAiConfigFromEnv(store);

  const app = createInstantScanApp({ store });

  if (isProd) {
    const distDir = path.resolve('dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get(/^(?!\/(api|healthz)(\/|$)).*/, (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = app.listen(port, host, () => {
    const storageLabel = databaseUrl ? 'PostgreSQL (DATABASE_URL)' : `SQLite (${dbPath})`;
    console.log(`Exposure Audit running at http://${host}:${port} [${storageLabel}]`);
  });

  const shutdown = () => {
    server.close();
    Promise.resolve(store.close()).finally(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
