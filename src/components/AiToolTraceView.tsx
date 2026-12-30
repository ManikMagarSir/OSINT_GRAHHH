import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import type { ScanAiRun } from '../api';

interface AiToolTraceViewProps {
  ai: ScanAiRun;
  onExportJson?: () => void;
}

export function AiToolTraceView({ ai, onExportJson }: AiToolTraceViewProps) {
  const [expandedIndex, setExpandedIndex] = useState<number | null>(0);
  const [copied, setCopied] = useState(false);

  async function handleCopyLog() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(ai, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API can be unavailable in restricted contexts.
    }
  }

  if (ai.toolTrace.length === 0) {
    return (
      <div className="border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
        The model did not invoke any OSINT tools during this run.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="text-slate-400 font-mono tabular-nums">
          {ai.toolTrace.length} tool call{ai.toolTrace.length === 1 ? '' : 's'} · {ai.steps} step{ai.steps === 1 ? '' : 's'} · {ai.model}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopyLog}
            className="px-2.5 py-1.5 border border-slate-700 hover:border-slate-500 text-slate-200 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy full log'}
          </button>
          {onExportJson && (
            <button
              type="button"
              onClick={onExportJson}
              className="px-2.5 py-1.5 border border-slate-700 hover:border-emerald-500 text-slate-200 hover:text-emerald-300 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
          )}
        </div>
      </div>

      <div className="border border-slate-800 bg-slate-900/50 divide-y divide-slate-800/80">
        {ai.toolTrace.map((entry, idx) => {
          const isOpen = expandedIndex === idx;
          return (
            <div key={`${entry.step}-${entry.tool}-${idx}`} className="text-xs">
              <button
                type="button"
                onClick={() => setExpandedIndex(isOpen ? null : idx)}
                className="w-full px-4 py-3 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-left hover:bg-slate-800/30 transition-colors cursor-pointer"
              >
                <span className="font-mono text-slate-500 tabular-nums w-12 shrink-0">
                  step {entry.step}
                </span>
                <span className="font-mono text-emerald-300 shrink-0">{entry.tool}</span>
                <span className="font-mono text-slate-400 flex-1 min-w-[200px] truncate">
                  {entry.summary}
                </span>
                <span className={`font-mono shrink-0 ${entry.ok ? 'text-emerald-400' : 'text-amber-300'}`}>
                  {entry.ok ? 'ok' : 'warn'}
                </span>
                <span className="font-mono text-slate-500 tabular-nums shrink-0">
                  {entry.durationMs}ms
                </span>
              </button>

              {isOpen && (
                <div className="px-4 pb-4 pt-1 space-y-2.5 bg-[#0b0f17]/60">
                  <div>
                    <div className="text-[11px] font-medium text-slate-500 mb-1">Arguments</div>
                    <pre className="p-2.5 bg-[#0b0f17] border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto whitespace-pre-wrap break-words">
                      {JSON.stringify(entry.args, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <div className="text-[11px] font-medium text-slate-500 mb-1">Result log</div>
                    <pre className="p-2.5 bg-[#0b0f17] border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-words max-h-72">
                      {entry.resultPreview}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
