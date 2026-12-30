import { useCallback, useEffect, useState } from 'react';
import { LogOut, ShieldCheck } from 'lucide-react';
import { gatewayApi, type AuditEntry, type PublicUser, type TargetView } from './api';
import { AuditLogView } from './components/AuditLogView';
import { FindingsView } from './components/FindingsView';
import { LoginView } from './components/LoginView';
import { TargetsView } from './components/TargetsView';

type Tab = 'targets' | 'findings' | 'audit';

export default function App() {
  // Session token is intentionally stored only in React memory (never localStorage/sessionStorage).
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<PublicUser | null>(null);
  const [tab, setTab] = useState<Tab>('targets');
  const [targets, setTargets] = useState<TargetView[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<TargetView | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);

  const refreshData = useCallback(async () => {
    if (!token) return;
    const [targetRes, auditRes] = await Promise.all([
      gatewayApi.listTargets(token),
      gatewayApi.listAuditLog(token, 100),
    ]);
    setTargets(targetRes.targets);
    setAuditEntries(auditRes.entries);
    setSelectedTarget((prev) =>
      prev ? targetRes.targets.find((t) => t.id === prev.id) ?? null : null,
    );
  }, [token]);

  useEffect(() => {
    if (token) {
      refreshData().catch(() => {
        // Errors are surfaced inside individual views.
      });
    }
  }, [token, refreshData]);

  async function handleLogout() {
    if (token) {
      try {
        await gatewayApi.logout(token);
      } catch {
        // Clear local session regardless.
      }
    }
    setToken(null);
    setUser(null);
    setTargets([]);
    setSelectedTarget(null);
    setAuditEntries([]);
    setTab('targets');
  }

  if (!token || !user) {
    return (
      <LoginView
        onAuthenticated={(newToken, newUser) => {
          setToken(newToken);
          setUser(newUser);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90">
        <div className="max-w-6xl mx-auto px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-emerald-400" />
            <span className="font-semibold text-sm tracking-tight">Exposure Audit Gateway</span>
          </div>

          <nav aria-label="Primary" className="flex items-center gap-1">
            {(['targets', 'findings', 'audit'] as const).map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setTab(item)}
                className={`px-3 py-1.5 text-xs font-medium capitalize transition-colors cursor-pointer ${
                  tab === item
                    ? 'bg-slate-800 text-emerald-300 border border-slate-700'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {item === 'audit' ? 'Audit log' : item}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-3">
            <span className="text-xs text-slate-400 font-mono hidden sm:inline">
              {user.email} ({user.role})
            </span>
            <button
              type="button"
              onClick={handleLogout}
              className="border border-slate-700 hover:border-slate-500 px-2.5 py-1.5 text-xs text-slate-300 flex items-center gap-1.5 cursor-pointer"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-6 py-8">
        {tab === 'targets' && (
          <TargetsView
            token={token}
            targets={targets}
            onRefresh={refreshData}
            onSelectFindings={(target) => {
              setSelectedTarget(target);
              setTab('findings');
            }}
          />
        )}
        {tab === 'findings' && <FindingsView token={token} target={selectedTarget} />}
        {tab === 'audit' && <AuditLogView entries={auditEntries} />}
      </main>
    </div>
  );
}
