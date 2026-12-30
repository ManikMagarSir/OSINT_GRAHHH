import 'dotenv/config';
import crypto from 'node:crypto';
import { createServer as createViteServer } from 'vite';
import { createGatewayApp } from './src/gateway/app';
import { LocalFileGatewayStore } from './src/gateway/fileStore';
import { createSmtpEmailSender } from './src/gateway/smtp';
import { defaultVerificationProviders } from './src/gateway/verification';

/**
 * Unified dev/preview entrypoint for local execution on port 3000.
 *
 * - Production (`NODE_ENV=production`) or any deployment with `DATABASE_URL`
 *   delegates strictly to `src/gateway/server.ts` (enforces resolved
 *   PIN_REQUIRED checks and PostgreSQL).
 * - Local non-production dev without `DATABASE_URL` binds strictly to
 *   `127.0.0.1` so other hosts on the network cannot reach the admin setup
 *   screen, and stores state in `.data/gateway-dev.json` (mode 0600).
 */
async function start(): Promise<void> {
  if (process.env.NODE_ENV === 'production' || Boolean(process.env.DATABASE_URL?.trim())) {
    await import('./src/gateway/server');
    return;
  }

  const port = Number.parseInt(process.env.PORT || '3000', 10);
  const hmacSecret =
    process.env.SESSION_HMAC_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

  const store = new LocalFileGatewayStore();
  let initialSetupToken = process.env.INITIAL_SETUP_TOKEN?.trim() || null;
  const userCount = await store.countUsers();

  if (!initialSetupToken && userCount === 0) {
    initialSetupToken = crypto.randomBytes(24).toString('hex');
    console.log('');
    console.log('=== Exposure Audit Gateway: One-Time Initial Setup Token ===');
    console.log(`INITIAL_SETUP_TOKEN=${initialSetupToken}`);
    console.log('Use this token once to create the first admin account.');
    console.log('============================================================');
    console.log('');
  }

  const smtpHost = process.env.SMTP_HOST?.trim() || null;
  const smtpFrom = process.env.SMTP_FROM?.trim() || null;
  const smtpPort = Number.parseInt(process.env.SMTP_PORT || '587', 10);

  const verificationProviders = {
    ...defaultVerificationProviders,
    sendEmailOtp:
      smtpHost && smtpFrom && Number.isInteger(smtpPort) && smtpPort > 0
        ? createSmtpEmailSender({
            host: smtpHost,
            port: smtpPort,
            user: process.env.SMTP_USER?.trim() || null,
            pass: process.env.SMTP_PASS?.trim() || null,
            from: smtpFrom,
          })
        : undefined,
  };

  const app = createGatewayApp({
    store,
    hmacSecret,
    initialSetupToken,
    storageMode: 'local-dev',
    verificationProviders,
  });

  const vite = await createViteServer({
    server: { middlewareMode: true },
    appType: 'spa',
  });

  app.use(vite.middlewares);

  // Strictly bind loopback only in local dev mode so LAN peers cannot access setup.
  app.listen(port, '127.0.0.1', () => {
    console.log(`Exposure Audit Gateway (local dev mode) listening on http://127.0.0.1:${port}`);
    console.log(
      'Storage: .data/gateway-dev.json (set DATABASE_URL + NODE_ENV=production for PostgreSQL & strict pin enforcement).',
    );
  });
}

start().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
