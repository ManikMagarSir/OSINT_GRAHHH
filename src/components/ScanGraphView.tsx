import { useState } from 'react';
import { ExternalLink } from 'lucide-react';
import type { ScanGraph, ScanGraphNode } from '../api';

interface ScanGraphViewProps {
  graph: ScanGraph;
  getPivotTarget?: (node: ScanGraphNode) => string | null;
  onPivot?: (target: string, mode: 'passive' | 'ai') => void;
}

const NODE_STROKE: Record<ScanGraphNode['severity'], string> = {
  critical: '#fb7185',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
  info: '#34d399',
};

const NODE_FILL: Record<ScanGraphNode['kind'], string> = {
  target: '#064e3b',
  dns: '#111827',
  mail: '#1e293b',
  tls: '#1e1b4b',
  http: '#0c4a6e',
  policy: '#172554',
  profile: '#064e3b',
  other: '#111827',
};

const LEGEND: Array<{ kind: ScanGraphNode['kind']; label: string }> = [
  { kind: 'target', label: 'input' },
  { kind: 'dns', label: 'dns' },
  { kind: 'mail', label: 'mail' },
  { kind: 'tls', label: 'tls' },
  { kind: 'http', label: 'http' },
  { kind: 'policy', label: 'policy' },
  { kind: 'profile', label: 'profile' },
];

export function ScanGraphView({ graph, getPivotTarget, onPivot }: ScanGraphViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(graph.nodes[0]?.id ?? null);
  const selected = graph.nodes.find((n) => n.id === selectedId) ?? graph.nodes[0] ?? null;
  const pivotTarget = selected && getPivotTarget ? getPivotTarget(selected) : null;

  return (
    <div className="border border-slate-800 bg-slate-900/50 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
        <span className="tabular-nums">
          {graph.nodes.length} nodes · {graph.edges.length} links
        </span>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px]">
          {LEGEND.map((item) => (
            <span key={item.kind} className="inline-flex items-center gap-1.5">
              <span
                className="inline-block w-2.5 h-2.5 border border-slate-600"
                style={{ backgroundColor: NODE_FILL[item.kind] }}
              />
              {item.label}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5 items-start">
        <div className="lg:col-span-3 border border-slate-800 bg-[#0b0f17] overflow-hidden">
          <svg
            viewBox="0 0 960 560"
            className="w-full h-auto block"
            role="img"
            aria-label="Exposure relationship graph"
          >
            {graph.edges.map((edge) => {
              const from = graph.nodes.find((n) => n.id === edge.from);
              const to = graph.nodes.find((n) => n.id === edge.to);
              if (!from || !to) return null;
              return (
                <line
                  key={edge.id}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke="#334155"
                  strokeWidth={1.25}
                />
              );
            })}

            {graph.nodes.map((node) => {
              const isRoot = node.kind === 'target';
              const isSelected = selected?.id === node.id;
              const width = isRoot ? 172 : 138;
              const height = isRoot ? 54 : 42;

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x - width / 2}, ${node.y - height / 2})`}
                  onClick={() => setSelectedId(node.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedId(node.id);
                    }
                  }}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.label}: ${node.sublabel}`}
                  className="cursor-pointer focus:outline-none"
                >
                  <rect
                    width={width}
                    height={height}
                    rx={4}
                    fill={node.status === 'unknown' ? '#111827' : NODE_FILL[node.kind]}
                    stroke={
                      isSelected
                        ? '#f8fafc'
                        : node.status === 'unknown'
                          ? '#475569'
                          : NODE_STROKE[node.severity]
                    }
                    strokeWidth={isSelected ? 2 : 1.25}
                    strokeDasharray={node.status === 'unknown' ? '4 2' : undefined}
                  />
                  <text
                    x={width / 2}
                    y={isRoot ? 23 : 18}
                    textAnchor="middle"
                    fill="#f8fafc"
                    fontSize={isRoot ? 12 : 10.5}
                    fontFamily="JetBrains Mono, ui-monospace, monospace"
                    fontWeight={isRoot ? 600 : 500}
                  >
                    {node.label.length > 20 ? `${node.label.slice(0, 17)}…` : node.label}
                  </text>
                  <text
                    x={width / 2}
                    y={isRoot ? 40 : 33}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize={9}
                    fontFamily="JetBrains Mono, ui-monospace, monospace"
                  >
                    {node.sublabel.length > 22 ? `${node.sublabel.slice(0, 19)}…` : node.sublabel}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="border-t lg:border-t-0 lg:border-l border-slate-800 pt-4 lg:pt-0 lg:pl-5 text-xs space-y-3">
          <h3 className="font-semibold text-slate-200">Selected node</h3>
          {selected ? (
            <dl className="space-y-2.5">
              <div>
                <dt className="text-slate-500">Label</dt>
                <dd className="text-slate-100 font-mono break-all mt-0.5">{selected.label}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Value</dt>
                <dd className="text-slate-300 font-mono break-all mt-0.5">{selected.sublabel}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Category · Severity</dt>
                <dd className="text-slate-300 font-mono mt-0.5">
                  {selected.kind} · {selected.severity}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Status</dt>
                <dd className="text-slate-300 font-mono mt-0.5">{selected.status}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Source</dt>
                <dd className="text-slate-400 font-mono break-all mt-0.5">{selected.source}</dd>
              </div>
              {selected.url && (
                <div>
                  <a
                    href={selected.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-emerald-400 hover:text-emerald-300 font-medium"
                  >
                    Open URL <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
              )}
              {pivotTarget && onPivot && (
                <div className="pt-2 border-t border-slate-800 space-y-2">
                  <div className="text-[11px] text-slate-500">
                    Pivot target: <span className="font-mono text-slate-300 break-all">{pivotTarget}</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => onPivot(pivotTarget, 'passive')}
                      className="px-2.5 py-1.5 text-[11px] font-medium border border-slate-700 hover:border-slate-500 text-slate-200 cursor-pointer transition-colors"
                    >
                      Scan node
                    </button>
                    <button
                      type="button"
                      onClick={() => onPivot(pivotTarget, 'ai')}
                      className="px-2.5 py-1.5 text-[11px] font-medium bg-emerald-600 hover:bg-emerald-500 text-white cursor-pointer transition-colors"
                    >
                      AI pivot
                    </button>
                  </div>
                </div>
              )}
            </dl>
          ) : (
            <p className="text-slate-500">Select any node on the graph.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
