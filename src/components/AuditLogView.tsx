import type { AuditEntry } from '../api';

interface AuditLogViewProps {
  entries: AuditEntry[];
}

export function AuditLogView({ entries }: AuditLogViewProps) {
  return (
    <section className="border border-slate-800 bg-slate-900/70">
      <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-100">Audit log ({entries.length})</h2>
        <span className="text-xs text-slate-400">Append-only record of auth, scope, and deletion events</span>
      </div>
      {entries.length === 0 ? (
        <div className="p-8 text-center text-sm text-slate-400">No audit entries found.</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Target ID</th>
                <th className="px-4 py-2.5">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 font-mono">
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                    {new Date(entry.at).toISOString()}
                  </td>
                  <td className="px-4 py-2.5 text-emerald-300">{entry.action}</td>
                  <td className="px-4 py-2.5 text-slate-400">{entry.targetId ?? '—'}</td>
                  <td className="px-4 py-2.5 text-slate-300">{entry.detail ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
