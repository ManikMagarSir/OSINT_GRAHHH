import { useEffect, useState } from 'react';
import { FileText, Network } from 'lucide-react';
import { gatewayApi, type TargetReport, type TargetView } from '../api';

interface FindingsViewProps {
  token: string;
  target: TargetView | null;
}

export function FindingsView({ token, target }: FindingsViewProps) {
  const [report, setReport] = useState<TargetReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!target) {
      setReport(null);
      setError(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    gatewayApi
      .getReport(token, target.id)
      .then((res) => {
        if (active) setReport(res);
      })
      .catch((err) => {
        if (active) {
          setReport(null);
          setError(err instanceof Error ? err.message : 'Unable to load findings.');
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token, target]);

  if (!target) {
    return (
      <div className="border border-slate-800 bg-slate-900/70 p-8 text-sm text-slate-400">
        Select a target from the Targets tab to inspect findings, the PostgreSQL read-only graph
        (Phase 5), and Markdown report export (Phase 6).
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="border border-slate-800 bg-slate-900/70 p-5 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100 font-mono">
            {target.type}
            {target.platform ? `/${target.platform}` : ''}: {target.value}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Read-only graph renders directly from the Gateway&apos;s PostgreSQL findings (flowsint
            dropped).
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs text-slate-400">
          <span className="flex items-center gap-1.5">
            <Network className="h-3.5 w-3.5" /> Graph: Phase 5
          </span>
          <span className="flex items-center gap-1.5">
            <FileText className="h-3.5 w-3.5" /> Markdown export: Phase 6
          </span>
        </div>
      </div>

      {loading && <div className="text-xs text-slate-400 p-4">Loading findings…</div>}

      {error && (
        <div
          role="alert"
          className="border border-amber-500/40 bg-amber-950/40 p-4 text-xs text-amber-200"
        >
          {error}
        </div>
      )}

      {report && (
        <div className="border border-slate-800 bg-slate-900/70">
          <div className="px-5 py-3 border-b border-slate-800 text-xs text-slate-300 flex justify-between">
            <span>Findings ({report.findingsCount})</span>
            <span className="text-slate-500">{report.note}</span>
          </div>
          {report.findings.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No findings recorded for this target yet. Scan adapters are gated on Phase 3 (open-asm)
              and Phase 4 (user-scanner).
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Value</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Confidence</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {report.findings.map((f) => (
                    <tr key={f.id}>
                      <td className="px-4 py-2.5 text-slate-300">{f.type}</td>
                      <td className="px-4 py-2.5 text-slate-100">{f.value}</td>
                      <td className="px-4 py-2.5 text-slate-300">{f.severity}</td>
                      <td className="px-4 py-2.5 text-slate-300">{f.confidence}</td>
                      <td className="px-4 py-2.5 text-slate-300">{f.status}</td>
                      <td className="px-4 py-2.5 text-slate-400">{f.source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
