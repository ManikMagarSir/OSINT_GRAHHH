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
      <div className="rounded-2xl border border-black/[0.08] bg-white p-8 text-center text-sm text-zinc-600">
        AI Sidekick answered right away without needing extra lookup steps.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="text-zinc-600 tabular-nums">
          {ai.toolTrace.length} lookup{ai.toolTrace.length === 1 ? '' : 's'} across {ai.steps} step{ai.steps === 1 ? '' : 's'} · {ai.model}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopyLog}
            className="min-h-[36px] px-3 py-1.5 rounded-xl border border-black/[0.08] bg-white hover:border-zinc-400 text-zinc-700 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {copied ? 'Copied' : 'Copy full steps'}
          </button>
          {onExportJson && (
            <button
              type="button"
              onClick={onExportJson}
              className="min-h-[36px] px-3 py-1.5 rounded-xl border border-black/[0.08] bg-white hover:border-zinc-950 text-zinc-700 hover:text-zinc-950 inline-flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Full File
            </button>
          )}
        </div>
      </div>

      <div className="rounded-2xl border border-black/[0.08] bg-white divide-y divide-zinc-100 overflow-hidden">
        {ai.toolTrace.map((entry, idx) => {
          const isOpen = expandedIndex === idx;
          return (
            <div key={`${entry.step}-${entry.tool}-${idx}`} className="text-xs">
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => setExpandedIndex(isOpen ? null : idx)}
                className="w-full px-5 py-3.5 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-left hover:bg-zinc-50 transition-colors cursor-pointer"
              >
                <span className="text-zinc-500 tabular-nums w-14 shrink-0">
                  Step {entry.step}
                </span>
                <span className="font-semibold text-blue-600 shrink-0">
                  {entry.tool.replaceAll('_', ' ')}
                </span>
                <span className="text-zinc-700 flex-1 min-w-[200px] truncate">
                  {entry.summary}
                </span>
                <span className={`font-medium shrink-0 ${entry.ok ? 'text-emerald-700' : 'text-amber-700'}`}>
                  {entry.ok ? 'Checked' : 'Partial'}
                </span>
                <span className="text-zinc-500 tabular-nums shrink-0">
                  {(entry.durationMs / 1000).toFixed(1)}s
                </span>
              </button>

              {isOpen && (
                <div className="px-5 pb-4 pt-2 space-y-3 bg-zinc-50 border-t border-zinc-100">
                  <div>
                    <div className="text-xs font-medium text-zinc-600 mb-1">Details checked</div>
                    <pre className="p-3 rounded-xl bg-white border border-black/[0.08] font-mono text-[11px] text-zinc-800 overflow-x-auto whitespace-pre-wrap wrap-anywhere">
                      {JSON.stringify(entry.args, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <div className="text-xs font-medium text-zinc-600 mb-1">Output</div>
                    <pre className="p-3 rounded-xl bg-white border border-black/[0.08] font-mono text-[11px] text-zinc-700 overflow-x-auto whitespace-pre-wrap wrap-anywhere max-h-72">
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
