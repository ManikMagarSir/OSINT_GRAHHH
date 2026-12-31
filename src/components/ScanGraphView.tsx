import { useState } from 'react';
import { ExternalLink } from 'lucide-react';
import type { ScanGraph, ScanGraphNode } from '../api';

interface ScanGraphViewProps {
  graph: ScanGraph;
  getPivotTarget?: (node: ScanGraphNode) => string | null;
  onPivot?: (target: string, mode: 'passive' | 'ai') => void;
}

const NODE_STROKE: Record<ScanGraphNode['severity'], string> = {
  critical: '#e11d48',
  high: '#d97706',
  medium: '#f59e0b',
  low: '#0284c7',
  info: '#4338ca',
};

const NODE_FILL: Record<ScanGraphNode['kind'], string> = {
  target: '#e0e7ff',
  dns: '#ffffff',
  mail: '#f0fdf4',
  tls: '#eef2ff',
  http: '#f0f9ff',
  policy: '#fefce8',
  profile: '#ecfdf5',
  other: '#f5f6fb',
};

const LEGEND: Array<{ kind: ScanGraphNode['kind']; label: string }> = [
  { kind: 'target', label: 'Starting lookup' },
  { kind: 'dns', label: 'Website address' },
  { kind: 'mail', label: 'Email setup' },
  { kind: 'tls', label: 'Security lock' },
  { kind: 'http', label: 'Web page' },
  { kind: 'policy', label: 'Safety rules' },
  { kind: 'profile', label: 'Public profile' },
];

export function ScanGraphView({ graph, getPivotTarget, onPivot }: ScanGraphViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(graph.nodes[0]?.id ?? null);
  const [focusedId, setFocusedId] = useState<string | null>(null);
  const selected = graph.nodes.find((n) => n.id === selectedId) ?? graph.nodes[0] ?? null;
  const pivotTarget = selected && getPivotTarget ? getPivotTarget(selected) : null;

  return (
    <div className="rounded-2xl border border-[var(--color-border)] bg-white p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
        <span className="font-semibold text-slate-700 tabular-nums">
          {graph.nodes.length} clues · {graph.edges.length} connections
        </span>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          {LEGEND.map((item) => (
            <span key={item.kind} className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="inline-block w-3 h-3 rounded-sm border border-slate-300"
                style={{ backgroundColor: NODE_FILL[item.kind] }}
              />
              {item.label}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5 items-start">
        <div className="lg:col-span-3 rounded-xl border border-[var(--color-border)] bg-[#f5f6fb] overflow-hidden">
          <svg
            viewBox="0 0 960 560"
            className="w-full h-auto block"
            role="img"
            aria-label="Visual map showing how discovered clues connect"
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
                  stroke="#cbd5e1"
                  strokeWidth={1.5}
                />
              );
            })}

            {graph.nodes.map((node) => {
              const isRoot = node.kind === 'target';
              const isSelected = selected?.id === node.id;
              const isFocused = focusedId === node.id;
              const width = isRoot ? 172 : 138;
              const height = isRoot ? 54 : 42;

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x - width / 2}, ${node.y - height / 2})`}
                  onClick={() => setSelectedId(node.id)}
                  onFocus={() => setFocusedId(node.id)}
                  onBlur={() => setFocusedId((cur) => (cur === node.id ? null : cur))}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedId(node.id);
                    }
                  }}
                  role="button"
                  tabIndex={0}
                  aria-pressed={isSelected}
                  aria-label={`${node.label}: ${node.sublabel}`}
                  className="cursor-pointer focus:outline-none"
                >
                  {isFocused && (
                    <rect
                      x={-4}
                      y={-4}
                      width={width + 8}
                      height={height + 8}
                      rx={10}
                      fill="none"
                      stroke="#4338ca"
                      strokeWidth={2}
                    />
                  )}
                  <rect
                    width={width}
                    height={height}
                    rx={8}
                    fill={node.status === 'unknown' ? '#f1f5f9' : NODE_FILL[node.kind]}
                    stroke={
                      isSelected
                        ? '#0f172a'
                        : node.status === 'unknown'
                          ? '#94a3b8'
                          : NODE_STROKE[node.severity]
                    }
                    strokeWidth={isSelected ? 2.25 : 1.5}
                    strokeDasharray={node.status === 'unknown' ? '4 2' : undefined}
                  />
                  <text
                    x={width / 2}
                    y={isRoot ? 23 : 18}
                    textAnchor="middle"
                    fill="#0f172a"
                    fontSize={isRoot ? 12 : 10.5}
                    fontFamily="Plus Jakarta Sans, sans-serif"
                    fontWeight={isRoot ? 700 : 600}
                  >
                    {node.label.length > 20 ? `${node.label.slice(0, 17)}…` : node.label}
                  </text>
                  <text
                    x={width / 2}
                    y={isRoot ? 40 : 33}
                    textAnchor="middle"
                    fill="#475569"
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

        <aside className="border-t lg:border-t-0 lg:border-l border-[var(--color-border)] pt-4 lg:pt-0 lg:pl-5 text-xs space-y-3">
          <h4 className="text-sm font-bold text-slate-900">Selected clue</h4>
          {selected ? (
            <dl className="space-y-3">
              <div>
                <dt className="text-slate-500">Title</dt>
                <dd className="text-slate-900 font-medium wrap-anywhere mt-0.5">{selected.label}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Detail</dt>
                <dd className="text-slate-700 font-mono wrap-anywhere mt-0.5">{selected.sublabel}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Source</dt>
                <dd className="text-slate-700 wrap-anywhere mt-0.5">{selected.source}</dd>
              </div>
              {selected.url && (
                <div>
                  <a
                    href={selected.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-indigo-700 hover:text-indigo-800 font-semibold underline underline-offset-2"
                  >
                    Open website link <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                </div>
              )}
              {pivotTarget && onPivot && (
                <div className="pt-3 border-t border-[var(--color-border)] space-y-2.5">
                  <div className="text-xs text-slate-600">
                    What&apos;s next? Look up{' '}
                    <span className="font-mono font-medium text-slate-900 wrap-anywhere">{pivotTarget}</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => onPivot(pivotTarget, 'passive')}
                      className="min-h-[36px] px-3 py-1.5 rounded-xl text-xs font-medium border border-[var(--color-border)] bg-white hover:border-indigo-600 text-slate-800 cursor-pointer transition-colors"
                    >
                      Look this up too
                    </button>
                    <button
                      type="button"
                      onClick={() => onPivot(pivotTarget, 'ai')}
                      className="min-h-[36px] px-3 py-1.5 rounded-xl text-xs font-semibold bg-indigo-700 hover:bg-indigo-800 text-white cursor-pointer transition-colors"
                    >
                      Ask AI Sidekick
                    </button>
                  </div>
                </div>
              )}
            </dl>
          ) : (
            <p className="text-slate-600">Click any box on the map to read what it means.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
