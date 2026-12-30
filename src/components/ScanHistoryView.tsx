import { FolderKanban, Trash2 } from 'lucide-react';
import type { CaseListItem, ScanRecord } from '../api';

interface ScanHistoryViewProps {
  scans: ScanRecord[];
  cases?: CaseListItem[];
  activeScanId: string | null;
  activeCaseId?: string | null;
  onOpen: (scanId: string) => void;
  onDelete: (scanId: string) => void;
  onOpenCase?: (caseId: string) => void;
  onDeleteCase?: (caseId: string) => void;
  onStartNew: () => void;
}

export function ScanHistoryView({
  scans,
  cases = [],
  activeScanId,
  activeCaseId = null,
  onOpen,
  onDelete,
  onOpenCase,
  onDeleteCase,
  onStartNew,
}: ScanHistoryViewProps) {
  if (scans.length === 0 && cases.length === 0) {
    return (
      <div className="border border-slate-800 bg-slate-900/50 p-10 text-center space-y-3">
        <p className="text-sm text-slate-300">No scans saved yet.</p>
        <p className="text-xs text-slate-500">
          Enter any domain, public IP, email address, username, or phone number in the scanner to create your first dossier.
        </p>
        <div className="pt-2">
          <button
            type="button"
            onClick={onStartNew}
            className="bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium px-4 py-2 transition-colors cursor-pointer"
          >
            Open Scanner
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {cases.length > 0 && onOpenCase && (
        <div className="space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
            <FolderKanban className="h-3.5 w-3.5 text-emerald-400" />
            <span>Case Dossiers ({cases.length})</span>
          </div>
          <div className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400 font-medium">
                <tr>
                  <th className="px-4 py-3">Case / Root Target</th>
                  <th className="px-4 py-3">Root Type</th>
                  <th className="px-4 py-3 text-right">Targets</th>
                  <th className="px-4 py-3 text-right">Scans</th>
                  <th className="px-4 py-3">Updated</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {cases.map((c) => (
                  <tr
                    key={c.id}
                    className={`hover:bg-slate-800/40 transition-colors ${
                      c.id === activeCaseId ? 'bg-slate-800/30' : ''
                    }`}
                  >
                    <td className="px-4 py-3 font-mono text-slate-100 whitespace-nowrap">{c.title}</td>
                    <td className="px-4 py-3 text-slate-400 font-mono whitespace-nowrap">{c.rootType}</td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-emerald-300">
                      {c.targetCount}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300">
                      {c.scanCount}
                    </td>
                    <td className="px-4 py-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(c.updatedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onOpenCase(c.id)}
                          className="text-emerald-400 hover:text-emerald-300 font-medium cursor-pointer"
                        >
                          Open dossier
                        </button>
                        {onDeleteCase && (
                          <button
                            type="button"
                            aria-label={`Delete case ${c.title}`}
                            onClick={() => onDeleteCase(c.id)}
                            className="text-slate-500 hover:text-rose-400 transition-colors cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {scans.length > 0 && (
        <div className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400 font-medium">
              <tr>
                <th className="px-4 py-3">Query</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Mode</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Findings</th>
                <th className="px-4 py-3 text-right">New</th>
                <th className="px-4 py-3 text-right">Resolved</th>
                <th className="px-4 py-3">Scanned</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {scans.map((s) => (
                <tr
                  key={s.id}
                  className={`hover:bg-slate-800/40 transition-colors ${
                    s.id === activeScanId ? 'bg-slate-800/30' : ''
                  }`}
                >
                  <td className="px-4 py-3 font-mono text-slate-100 whitespace-nowrap">{s.inputValue}</td>
                  <td className="px-4 py-3 text-slate-400 font-mono whitespace-nowrap">{s.inputType}</td>
                  <td
                    className={`px-4 py-3 font-mono whitespace-nowrap ${
                      s.mode === 'ai' ? 'text-emerald-300' : 'text-slate-400'
                    }`}
                  >
                    {s.mode === 'ai' ? 'ai' : 'passive'}
                  </td>
                  <td
                    className={`px-4 py-3 font-mono whitespace-nowrap ${
                      s.status === 'completed'
                        ? 'text-emerald-400'
                        : s.status === 'failed'
                          ? 'text-rose-400'
                          : 'text-amber-300'
                    }`}
                  >
                    {s.status}
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-200">
                    {s.summary?.totalCount ?? '—'}
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-sky-300">
                    {s.summary?.newCount ?? '—'}
                  </td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-emerald-300">
                    {s.summary?.resolvedCount ?? '—'}
                  </td>
                  <td className="px-4 py-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {new Date(s.startedAt).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => onOpen(s.id)}
                        className="text-emerald-400 hover:text-emerald-300 font-medium cursor-pointer"
                      >
                        Open
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete scan for ${s.inputValue}`}
                        onClick={() => onDelete(s.id)}
                        className="text-slate-500 hover:text-rose-400 transition-colors cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

