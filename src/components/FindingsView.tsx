import { useEffect, useState } from 'react';
import { Download, Network, Table2 } from 'lucide-react';
import { gatewayApi, type ExposureGraph, type TargetReport, type TargetView } from '../api';
import { ExposureGraphView } from './ExposureGraph';

interface FindingsViewProps {
  token: string;
  target: TargetView | null;
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'text-rose-300',
  high: 'text-orange-300',
  medium: 'text-amber-300',
  low: 'text-sky-300',
  info: 'text-emerald-300',
};

export function FindingsView({ token, target }: FindingsViewProps) {
  const [report, setReport] = useState<TargetReport | null>(null);
  const [graph, setGraph] = useState<ExposureGraph | null>(null);
  const [viewMode, setViewMode] = useState<'table' | 'graph'>('table');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    if (!target) {
      setReport(null);
      setGraph(null);
      setError(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    Promise.all([gatewayApi.getReport(token, target.id), gatewayApi.getGraph(token, target.id)])
      .then(([reportRes, graphRes]) => {
        if (!active) return;
        setReport(reportRes);
        setGraph(graphRes);
      })
      .catch((err) => {
        if (!active) return;
        setReport(null);
        setGraph(null);
        setError(err instanceof Error ? err.message : 'Unable to load findings.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token, target]);

  async function handleExportMarkdown() {
    if (!target) return;
    setDownloading(true);
    setError(null);
    try {
      const md = await gatewayApi.getReportMarkdown(token, target.id);
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `exposure-report-${target.value.replaceAll(/[^a-z0-9._-]/gi, '_')}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export Markdown report.');
    } finally {
      setDownloading(false);
    }
  }

  if (!target) {
    return (
      <div className="border border-slate-800 bg-slate-900/70 p-8 text-sm text-slate-400">
        Select a target from the Targets tab to inspect ranked findings, remediation steps, the
        read-only exposure graph, and Markdown report export.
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
          {report && (
            <p className="text-xs text-slate-400 mt-1">
              {report.summary.critical} critical · {report.summary.high} high ·{' '}
              {report.summary.medium} medium · {report.summary.low} low · {report.summary.info} info
            </p>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setViewMode('table')}
            className={`px-3 py-1.5 text-xs border flex items-center gap-1.5 cursor-pointer ${
              viewMode === 'table'
                ? 'border-emerald-500/60 bg-slate-800 text-emerald-300'
                : 'border-slate-700 bg-slate-950 text-slate-300'
            }`}
          >
            <Table2 className="h-3.5 w-3.5" /> Ranked report
          </button>
          <button
            type="button"
            onClick={() => setViewMode('graph')}
            className={`px-3 py-1.5 text-xs border flex items-center gap-1.5 cursor-pointer ${
              viewMode === 'graph'
                ? 'border-emerald-500/60 bg-slate-800 text-emerald-300'
                : 'border-slate-700 bg-slate-950 text-slate-300'
            }`}
          >
            <Network className="h-3.5 w-3.5" /> Exposure graph
          </button>
          {report && (
            <button
              type="button"
              disabled={downloading}
              onClick={handleExportMarkdown}
              className="border border-slate-700 hover:border-slate-500 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer disabled:text-slate-500"
            >
              <Download className="h-3.5 w-3.5" />
              {downloading ? 'Exporting…' : 'Export Markdown'}
            </button>
          )}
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

      {report && viewMode === 'graph' && graph && <ExposureGraphView graph={graph} />}

      {report && viewMode === 'table' && (
        <div className="border border-slate-800 bg-slate-900/70">
          <div className="px-5 py-3 border-b border-slate-800 text-xs text-slate-300 flex justify-between">
            <span>Ranked exposures ({report.findingsCount})</span>
            <span className="text-slate-500">Ordered by status and severity</span>
          </div>
          {report.findings.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No findings recorded yet. Verify this target and run a passive discovery scan.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <tr>
                    <th className="px-4 py-2.5">#</th>
                    <th className="px-4 py-2.5">Severity</th>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5">Value</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Fix step</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {report.findings.map((f) => (
                    <tr key={f.id}>
                      <td className="px-4 py-2.5 font-mono text-slate-500">{f.rank}</td>
                      <td
                        className={`px-4 py-2.5 font-mono uppercase ${SEVERITY_CLASS[f.severity] ?? 'text-slate-300'}`}
                      >
                        {f.severity}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300 whitespace-nowrap">
                        {f.type}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-100 break-all">{f.value}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{f.status}</td>
                      <td className="px-4 py-2.5 text-slate-300 max-w-md">{f.fixStep}</td>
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
