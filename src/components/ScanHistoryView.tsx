import { FolderOpen, Trash2 } from 'lucide-react';
import type { CaseListItem, ScanRecord } from '../api';
import { friendlyTargetTypeLabel } from '../utils/plainEnglish';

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
      <div className="rounded-2xl border border-[var(--color-border)] bg-white p-10 text-center space-y-3">
        <p className="text-base font-bold text-slate-900">No saved lookups yet</p>
        <p className="text-sm text-slate-600 max-w-md mx-auto">
          Run your first lookup on an email, @username, phone number, or website and it will show up right here.
        </p>
        <div className="pt-2">
          <button
            type="button"
            onClick={onStartNew}
            className="min-h-[42px] rounded-xl bg-indigo-700 hover:bg-indigo-800 text-white text-sm font-semibold px-5 py-2.5 transition-colors cursor-pointer"
          >
            Start your first lookup
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {cases.length > 0 && onOpenCase && (
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <FolderOpen className="h-4 w-4 text-indigo-700" aria-hidden="true" />
            <span>Connected investigations ({cases.length})</span>
          </div>

          <div className="sm:hidden rounded-2xl border border-[var(--color-border)] bg-white divide-y divide-slate-100">
            {cases.map((c) => (
              <div
                key={c.id}
                className={`p-3.5 flex items-center justify-between gap-3 ${
                  c.id === activeCaseId ? 'bg-indigo-50/50' : ''
                }`}
              >
                <button
                  type="button"
                  onClick={() => onOpenCase(c.id)}
                  className="min-w-0 flex-1 text-left cursor-pointer"
                >
                  <div className="text-sm font-semibold text-slate-900 truncate">{c.title}</div>
                  <div className="text-xs text-slate-600 mt-0.5 tabular-nums">
                    {friendlyTargetTypeLabel(c.rootType)} · {c.targetCount} target{c.targetCount === 1 ? '' : 's'}
                  </div>
                </button>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpenCase(c.id)}
                    className="min-h-[36px] px-3 rounded-xl bg-indigo-50 text-indigo-700 text-xs font-semibold cursor-pointer"
                  >
                    Open
                  </button>
                  {onDeleteCase && (
                    <button
                      type="button"
                      aria-label={`Delete report ${c.title}`}
                      onClick={() => onDeleteCase(c.id)}
                      className="min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-xl text-slate-500 hover:text-rose-700 hover:bg-rose-50 cursor-pointer"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          <div className="hidden sm:block rounded-2xl border border-[var(--color-border)] bg-white overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--color-border)] bg-[#f5f6fb] text-slate-700 font-semibold">
                <tr>
                  <th className="px-4 py-3">Investigation</th>
                  <th className="px-4 py-3">Started with</th>
                  <th className="px-4 py-3 text-right">Targets</th>
                  <th className="px-4 py-3 text-right">Lookups</th>
                  <th className="px-4 py-3">Last updated</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {cases.map((c) => (
                  <tr
                    key={c.id}
                    className={`hover:bg-[#f5f6fb]/80 transition-colors ${
                      c.id === activeCaseId ? 'bg-indigo-50/50' : ''
                    }`}
                  >
                    <td className="px-4 py-3 font-medium text-slate-900 whitespace-nowrap">{c.title}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">
                      {friendlyTargetTypeLabel(c.rootType)}
                    </td>
                    <td className="px-4 py-3 text-right font-semibold tabular-nums text-indigo-700">
                      {c.targetCount}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-slate-700">
                      {c.scanCount}
                    </td>
                    <td className="px-4 py-3 tabular-nums text-slate-600 whitespace-nowrap">
                      {new Date(c.updatedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onOpenCase(c.id)}
                          className="text-indigo-700 hover:text-indigo-800 font-semibold cursor-pointer py-1"
                        >
                          Open report
                        </button>
                        {onDeleteCase && (
                          <button
                            type="button"
                            aria-label={`Delete report ${c.title}`}
                            onClick={() => onDeleteCase(c.id)}
                            className="p-1.5 rounded-lg text-slate-500 hover:text-rose-700 hover:bg-rose-50 transition-colors cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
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
        <div className="space-y-3">
          <h2 className="text-sm font-bold text-slate-900">Individual lookups ({scans.length})</h2>

          <div className="sm:hidden rounded-2xl border border-[var(--color-border)] bg-white divide-y divide-slate-100">
            {scans.map((s) => (
              <div
                key={s.id}
                className={`p-3.5 flex items-center justify-between gap-3 ${
                  s.id === activeScanId ? 'bg-indigo-50/50' : ''
                }`}
              >
                <button
                  type="button"
                  onClick={() => onOpen(s.id)}
                  className="min-w-0 flex-1 text-left cursor-pointer"
                >
                  <div className="font-mono text-sm font-semibold text-slate-900 truncate">{s.inputValue}</div>
                  <div className="text-xs text-slate-600 mt-0.5 tabular-nums">
                    {friendlyTargetTypeLabel(s.inputType)} · {s.summary?.totalCount ?? 0} clues
                  </div>
                </button>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpen(s.id)}
                    className="min-h-[36px] px-3 rounded-xl bg-indigo-50 text-indigo-700 text-xs font-semibold cursor-pointer"
                  >
                    Open
                  </button>
                  <button
                    type="button"
                    aria-label={`Delete report for ${s.inputValue}`}
                    onClick={() => onDelete(s.id)}
                    className="min-h-[36px] min-w-[36px] inline-flex items-center justify-center rounded-xl text-slate-500 hover:text-rose-700 hover:bg-rose-50 cursor-pointer"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))}
          </div>

          <div className="hidden sm:block rounded-2xl border border-[var(--color-border)] bg-white overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--color-border)] bg-[#f5f6fb] text-slate-700 font-semibold">
                <tr>
                  <th className="px-4 py-3">Checked</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Method</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Clues found</th>
                  <th className="px-4 py-3 text-right">New</th>
                  <th className="px-4 py-3 text-right">Sorted out</th>
                  <th className="px-4 py-3">Date</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {scans.map((s) => (
                  <tr
                    key={s.id}
                    className={`hover:bg-[#f5f6fb]/80 transition-colors ${
                      s.id === activeScanId ? 'bg-indigo-50/50' : ''
                    }`}
                  >
                    <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">{s.inputValue}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">
                      {friendlyTargetTypeLabel(s.inputType)}
                    </td>
                    <td
                      className={`px-4 py-3 whitespace-nowrap ${
                        s.mode === 'ai' ? 'text-indigo-700 font-medium' : 'text-slate-600'
                      }`}
                    >
                      {s.mode === 'ai' ? 'AI Sidekick' : 'Quick check'}
                    </td>
                    <td
                      className={`px-4 py-3 font-medium whitespace-nowrap ${
                        s.status === 'completed'
                          ? 'text-emerald-700'
                          : s.status === 'failed'
                            ? 'text-rose-700'
                            : 'text-amber-700'
                      }`}
                    >
                      {s.status === 'completed' ? 'Done' : s.status === 'failed' ? 'Issue' : 'Looking'}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-slate-900 font-medium">
                      {s.summary?.totalCount ?? '—'}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-sky-700">
                      {s.summary?.newCount ?? '—'}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-emerald-700">
                      {s.summary?.resolvedCount ?? '—'}
                    </td>
                    <td className="px-4 py-3 tabular-nums text-slate-600 whitespace-nowrap">
                      {new Date(s.startedAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onOpen(s.id)}
                          className="text-indigo-700 hover:text-indigo-800 font-semibold cursor-pointer py-1"
                        >
                          Open
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete report for ${s.inputValue}`}
                          onClick={() => onDelete(s.id)}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-rose-700 hover:bg-rose-50 transition-colors cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
