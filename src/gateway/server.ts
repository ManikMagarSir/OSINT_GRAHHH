import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';
import { createGatewayApp } from './app';
import { loadGatewayConfig, scanFileForPinPlaceholders } from './config';
import { createSmtpEmailSender } from './smtp';
import { PostgresGatewayStore } from './store';
import { defaultVerificationProviders } from './verification';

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
  const verificationProviders = {
    ...defaultVerificationProviders,
    sendEmailOtp:
      config.smtpConfigured && config.smtpHost && config.smtpFrom
        ? createSmtpEmailSender({
            host: config.smtpHost,
            port: config.smtpPort,
            user: config.smtpUser,
            pass: config.smtpPass,
            from: config.smtpFrom,
          })
        : undefined,
  };

  const app = createGatewayApp({
    store,
    hmacSecret: config.sessionHmacSecret,
    initialSetupToken: config.initialSetupToken,
    sessionTtlHours: config.sessionTtlHours,
    allowedOrigin: config.allowedOrigin,
    storageMode: 'postgres',
    verificationProviders,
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
