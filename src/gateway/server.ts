import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { createGatewayApp } from './app';
import { loadGatewayConfig, scanFileForPinPlaceholders } from './config';
import { PostgresGatewayStore } from './store';

async function main(): Promise<void> {
  // Refuse to start if any PIN_REQUIRED placeholder remains in compose or env.
  const composeHits = scanFileForPinPlaceholders('docker-compose.yml');
  if (composeHits.length > 0) {
    throw new Error(
      `Startup aborted: docker-compose.yml still contains PIN_REQUIRED markers:\n- ${composeHits.join('\n- ')}`,
    );
  }

  const config = loadGatewayConfig(process.env);
  const pool = new Pool({ connectionString: config.databaseUrl });

  // Verify PostgreSQL connectivity and that Phase 2 migrations have been applied.
  await pool.query('SELECT 1 FROM users LIMIT 1');

  const store = new PostgresGatewayStore(pool);
  const app = createGatewayApp({
    store,
    hmacSecret: config.sessionHmacSecret,
    sessionTtlHours: config.sessionTtlHours,
    allowedOrigin: config.allowedOrigin,
  });

  // Serve the Gateway's own built UI (no separate preview demo).
  const distDir = path.resolve('dist');
  if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get(/^(?!\/(auth|targets|scans|audit-log|healthz)(\/|$)).*/, (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(config.port, '0.0.0.0', () => {
    console.log(`Exposure Audit Gateway listening on port ${config.port}`);
  });

  const shutdown = async () => {
    server.close();
    await pool.end();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
