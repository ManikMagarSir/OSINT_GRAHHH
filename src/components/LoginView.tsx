import { type FormEvent, useEffect, useState } from 'react';
import { Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ApiError, gatewayApi, type PublicUser } from '../api';

interface LoginViewProps {
  onAuthenticated: (token: string, user: PublicUser) => void;
}

export function LoginView({ onAuthenticated }: LoginViewProps) {
  const [needsSetup, setNeedsSetup] = useState<boolean | null>(null);
  const [setupTokenConfigured, setSetupTokenConfigured] = useState(true);
  const [storageMode, setStorageMode] = useState<'postgres' | 'local-dev' | null>(null);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [setupToken, setSetupToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [unreachable, setUnreachable] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    gatewayApi
      .authStatus()
      .then((res) => {
        if (!active) return;
        setNeedsSetup(res.needsInitialSetup);
        setSetupTokenConfigured(res.setupTokenConfigured ?? true);
        setStorageMode(res.storageMode ?? null);
        setUnreachable(false);
      })
      .catch((err) => {
        if (!active) return;
        setNeedsSetup(false);
        setUnreachable(true);
        setError(err instanceof ApiError ? err.message : 'Unable to reach Gateway API.');
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const result = needsSetup
        ? await gatewayApi.setupAdmin(email, password, setupToken)
        : await gatewayApi.login(email, password);
      setPassword('');
      setSetupToken('');
      onAuthenticated(result.token, result.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-md border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="h-10 w-10 border border-emerald-500/40 bg-emerald-500/10 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-slate-100">
              Exposure Audit Gateway
            </h1>
            <p className="text-xs text-slate-400">
              Owner-verified exposure audits ·{' '}
              {storageMode === 'local-dev'
                ? 'Local dev storage (.data/gateway-dev.json)'
                : 'PostgreSQL-backed'}
            </p>
          </div>
        </div>

        {unreachable && (
          <div
            role="alert"
            className="mb-5 border border-amber-500/40 bg-amber-950/50 p-3 text-xs text-amber-200 flex gap-2"
          >
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" />
            <div>
              <p className="font-medium">Gateway server not connected</p>
              <p className="mt-1 text-amber-200/80">
                Resolve all <code className="font-mono">PIN_REQUIRED_*</code> placeholders in{' '}
                <code className="font-mono">.env</code>, run database migrations, and start the
                gateway server. No demo bypass or mock data is enabled.
              </p>
            </div>
          </div>
        )}

        <h2 className="text-sm font-medium text-slate-200 mb-1">
          {needsSetup ? 'Initial admin setup' : 'Sign in'}
        </h2>
        <p className="text-xs text-slate-400 mb-5">
          {needsSetup
            ? 'No accounts exist yet. Claim the first admin account (locks permanently after setup).'
            : 'Session tokens stay strictly in memory and clear when you close or reload the tab.'}
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="gateway-email" className="block text-xs font-medium text-slate-300 mb-1">
              Email address
            </label>
            <input
              id="gateway-email"
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              placeholder="owner@example.com"
            />
          </div>

          <div>
            <label
              htmlFor="gateway-password"
              className="block text-xs font-medium text-slate-300 mb-1"
            >
              Password
            </label>
            <input
              id="gateway-password"
              type="password"
              required
              minLength={needsSetup ? 10 : 1}
              autoComplete={needsSetup ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              placeholder={needsSetup ? 'At least 10 characters' : '••••••••••'}
            />
          </div>

          {needsSetup && !setupTokenConfigured && (
            <div
              role="alert"
              className="border border-amber-500/40 bg-amber-950/50 px-3 py-2 text-xs text-amber-200"
            >
              Set <code className="font-mono">INITIAL_SETUP_TOKEN</code> in{' '}
              <code className="font-mono">.env</code> and restart the gateway before claiming the
              admin account.
            </div>
          )}

          {needsSetup && (
            <div>
              <label
                htmlFor="gateway-setup-token"
                className="block text-xs font-medium text-slate-300 mb-1"
              >
                One-time setup token
              </label>
              <input
                id="gateway-setup-token"
                type="password"
                required
                autoComplete="off"
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                className="w-full border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono text-slate-100 focus:border-emerald-500 focus:outline-none"
                placeholder="Paste INITIAL_SETUP_TOKEN"
              />
            </div>
          )}

          {error && !unreachable && (
            <div
              role="alert"
              className="border border-rose-500/40 bg-rose-950/50 px-3 py-2 text-xs text-rose-200"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting || unreachable}
            className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white text-sm font-medium py-2.5 px-4 flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            <Lock className="h-4 w-4" />
            {submitting
              ? 'Processing…'
              : needsSetup
                ? 'Create admin account'
                : 'Sign in to Gateway'}
          </button>
        </form>
      </div>
    </main>
  );
}
