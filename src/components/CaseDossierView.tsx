import { Download, FileText, FolderKanban, Printer } from 'lucide-react';
import type { CaseDossierPayload, ScanGraphNode } from '../api';
import type { ScanInputType } from '../shared/detect';
import { ScanGraphView } from './ScanGraphView';

interface CaseDossierViewProps {
  dossier: CaseDossierPayload;
  activeScanId: string;
  exporting: boolean;
  onSelectScan: (scanId: string) => void;
  onPivot: (target: string, type: ScanInputType | undefined, mode: 'passive' | 'ai') => void;
  getPivotTarget: (node: ScanGraphNode) => string | null;
  onExportMarkdown: () => void;
  onExportJson: () => void;
  onExportHtml: () => void;
  onPrintPdf: () => void;
}

const SEV_CLASS: Record<string, string> = {
  critical: 'text-rose-400',
  high: 'text-orange-400',
  medium: 'text-amber-300',
  low: 'text-sky-300',
  info: 'text-slate-400',
};

export function CaseDossierView({
  dossier,
  activeScanId,
  exporting,
  onSelectScan,
  onPivot,
  getPivotTarget,
  onExportMarkdown,
  onExportJson,
  onExportHtml,
  onPrintPdf,
}: CaseDossierViewProps) {
  const { caseRecord, report, graph } = dossier;

  return (
    <div className="space-y-6">
      <section className="border border-slate-800 bg-slate-900/50 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
              <FolderKanban className="h-3.5 w-3.5" />
              <span>UNIFIED CASE DOSSIER</span>
            </div>
            <h3 className="text-lg font-semibold font-mono text-slate-100">{caseRecord.title}</h3>
            <p className="text-xs font-mono text-slate-400 tabular-nums">
              {report.targetsCount} linked target{report.targetsCount === 1 ? '' : 's'} · {report.scansCount} scan
              {report.scansCount === 1 ? '' : 's'} · {report.findingsCount} deduplicated finding
              {report.findingsCount === 1 ? '' : 's'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onPrintPdf}
              className="px-3 py-1.5 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 text-white inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Printer className="h-3.5 w-3.5" />
              Print / PDF Dossier
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportHtml}
              className="px-3 py-1.5 text-xs font-medium border border-slate-700 hover:border-emerald-500 text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer disabled:text-slate-500"
            >
              <FileText className="h-3.5 w-3.5" />
              HTML
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportMarkdown}
              className="px-3 py-1.5 text-xs font-medium border border-slate-700 hover:border-emerald-500 text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer disabled:text-slate-500"
            >
              <Download className="h-3.5 w-3.5" />
              Markdown
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportJson}
              className="px-3 py-1.5 text-xs font-medium border border-slate-700 hover:border-emerald-500 text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer disabled:text-slate-500"
            >
              <Download className="h-3.5 w-3.5" />
              JSON
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 pt-2 border-t border-slate-800">
          {report.targets.map((t) => {
            const isActive = t.latestScanId === activeScanId;
            return (
              <div
                key={`${t.inputType}:${t.inputValue}`}
                className={`border p-3 flex items-center justify-between gap-2 text-xs ${
                  isActive ? 'border-emerald-500 bg-slate-900' : 'border-slate-800 bg-[#0b0f17]'
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-slate-100 truncate">{t.inputValue}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {t.inputType} · {t.scanCount} scan{t.scanCount === 1 ? '' : 's'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectScan(t.latestScanId)}
                  className="text-emerald-400 hover:text-emerald-300 font-medium shrink-0 cursor-pointer"
                >
                  {isActive ? 'Viewing' : 'Inspect'}
                </button>
              </div>
            );
          })}
        </div>
      </section>

      <section className="space-y-2">
        <div className="flex items-center justify-between text-xs text-slate-400">
          <h4 className="font-medium text-slate-200">Auto-merged target graph</h4>
          <span className="font-mono text-[11px]">
            Pivoting from any node adds it to this dossier
          </span>
        </div>
        <ScanGraphView
          graph={graph}
          getPivotTarget={getPivotTarget}
          onPivot={(target, mode) => onPivot(target, undefined, mode)}
        />
      </section>

      <section className="border border-slate-800 bg-slate-900/50 overflow-x-auto">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-xs">
          <span className="font-medium text-slate-200">
            Unified deduplicated findings ({report.findingsCount})
          </span>
          <span className="font-mono text-slate-400 tabular-nums">
            {report.counts.critical} crit · {report.counts.high} high · {report.counts.medium} med
          </span>
        </div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400 font-medium">
            <tr>
              <th className="px-4 py-2.5">Severity</th>
              <th className="px-4 py-2.5">Target</th>
              <th className="px-4 py-2.5">Signal</th>
              <th className="px-4 py-2.5">Value</th>
              <th className="px-4 py-2.5">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {report.findings.map((f) => (
              <tr key={`${f.inputValue}-${f.id}`} className="hover:bg-slate-800/30">
                <td className={`px-4 py-2.5 font-mono font-medium whitespace-nowrap ${SEV_CLASS[f.severity]}`}>
                  {f.severity}
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">{f.inputValue}</td>
                <td className="px-4 py-2.5 font-mono text-slate-200">{f.type}</td>
                <td className="px-4 py-2.5 font-mono text-slate-400 break-all max-w-sm">{f.value}</td>
                <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">{f.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
