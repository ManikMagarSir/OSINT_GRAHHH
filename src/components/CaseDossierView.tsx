import { Download, FileText, FolderOpen, Printer } from 'lucide-react';
import type { CaseDossierPayload, ScanGraphNode } from '../api';
import type { ScanInputType } from '../shared/detect';
import {
  describeFindingForHumans,
  friendlyStatusLabel,
  friendlyTargetTypeLabel,
} from '../utils/plainEnglish';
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

const URGENCY_CLASS: Record<string, string> = {
  danger: 'text-rose-700 font-semibold',
  warning: 'text-amber-700 font-semibold',
  info: 'text-blue-600 font-medium',
  neutral: 'text-zinc-600',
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
      <section className="rounded-3xl border border-black/[0.08] bg-white p-6 space-y-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600">
              <FolderOpen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Connected Clues Report</span>
            </div>
            <h3 className="font-display text-xl font-semibold text-zinc-950 wrap-anywhere">{caseRecord.title}</h3>
            <p className="text-sm text-zinc-600 tabular-nums">
              {report.targetsCount} connected thing{report.targetsCount === 1 ? '' : 's'} · {report.scansCount} lookup
              {report.scansCount === 1 ? '' : 's'} · {report.findingsCount} clue
              {report.findingsCount === 1 ? '' : 's'} found
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={onPrintPdf}
              className="min-h-[40px] px-4 py-2 rounded-xl text-xs font-semibold bg-zinc-950 hover:bg-zinc-800 text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors"
            >
              <Printer className="h-3.5 w-3.5" aria-hidden="true" />
              Save PDF
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportHtml}
              className="min-h-[40px] px-3.5 py-2 rounded-xl text-xs font-medium border border-black/[0.08] bg-white hover:border-zinc-400 text-zinc-700 hover:text-zinc-950 inline-flex items-center gap-1.5 cursor-pointer disabled:text-zinc-400 whitespace-nowrap transition-colors"
            >
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
              Web Page
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportMarkdown}
              className="min-h-[40px] px-3.5 py-2 rounded-xl text-xs font-medium border border-black/[0.08] bg-white hover:border-zinc-400 text-zinc-700 hover:text-zinc-950 inline-flex items-center gap-1.5 cursor-pointer disabled:text-zinc-400 whitespace-nowrap transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Save Summary
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={onExportJson}
              className="min-h-[40px] px-3.5 py-2 rounded-xl text-xs font-medium border border-black/[0.08] bg-white hover:border-zinc-400 text-zinc-700 hover:text-zinc-950 inline-flex items-center gap-1.5 cursor-pointer disabled:text-zinc-400 whitespace-nowrap transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Full File
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 pt-4 border-t border-zinc-100">
          {report.targets.map((t) => {
            const isActive = t.latestScanId === activeScanId;
            return (
              <div
                key={`${t.inputType}:${t.inputValue}`}
                className={`rounded-xl border p-3.5 flex items-center justify-between gap-2 text-xs ${
                  isActive ? 'border-zinc-950 bg-blue-50/40' : 'border-black/[0.08] bg-zinc-50'
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono font-medium text-zinc-950 truncate">{t.inputValue}</div>
                  <div className="text-zinc-500 mt-0.5">
                    {friendlyTargetTypeLabel(t.inputType)} · {t.scanCount} lookup{t.scanCount === 1 ? '' : 's'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectScan(t.latestScanId)}
                  className="text-zinc-950 hover:text-blue-600 font-semibold shrink-0 cursor-pointer py-1 px-2"
                >
                  {isActive ? 'Viewing' : 'Open'}
                </button>
              </div>
            );
          })}
        </div>
      </section>

      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
          <h4 className="font-display font-semibold text-zinc-950">How these clues connect</h4>
          <span className="text-xs text-zinc-600">
            Click any box on the map to follow the trail and look up connected accounts
          </span>
        </div>
        <ScanGraphView
          graph={graph}
          getPivotTarget={getPivotTarget}
          onPivot={(target, mode) => onPivot(target, undefined, mode)}
        />
      </section>

      <section className="rounded-2xl border border-black/[0.08] bg-white overflow-x-auto">
        <div className="px-5 py-3.5 border-b border-black/[0.08] flex flex-wrap items-center justify-between gap-2 text-sm">
          <span className="font-display font-semibold text-zinc-950">
            All connected clues ({report.findingsCount})
          </span>
          <span className="text-xs text-zinc-600 tabular-nums">
            {report.counts.critical + report.counts.high} watch out · {report.counts.medium} worth a peek
          </span>
        </div>
        <table className="w-full text-left text-xs">
          <thead className="border-b border-black/[0.08] bg-zinc-50/90 text-zinc-600 font-semibold">
            <tr>
              <th className="px-4 py-3">Priority</th>
              <th className="px-4 py-3">Checked</th>
              <th className="px-4 py-3">Clue</th>
              <th className="px-4 py-3">What was spotted</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100">
            {report.findings.map((f) => {
              const human = describeFindingForHumans(f);
              return (
                <tr key={`${f.inputValue}-${f.id}`} className="hover:bg-zinc-50 transition-colors">
                  <td className={`px-4 py-3 whitespace-nowrap ${URGENCY_CLASS[human.urgencyTone]}`}>
                    {human.urgencyLabel}
                  </td>
                  <td className="px-4 py-3 font-mono text-zinc-700 whitespace-nowrap">{f.inputValue}</td>
                  <td className="px-4 py-3 text-zinc-950 font-medium">{human.title}</td>
                  <td className="px-4 py-3 font-mono text-zinc-700 wrap-anywhere max-w-sm">{f.value}</td>
                  <td className="px-4 py-3 text-zinc-600 whitespace-nowrap">
                    {friendlyStatusLabel(f.status)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
    </div>
  );
}
