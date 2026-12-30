import { useState } from 'react';
import type { ExposureGraph, GraphNode } from '../api';

interface ExposureGraphProps {
  graph: ExposureGraph;
}

const NODE_STROKE: Record<GraphNode['severity'], string> = {
  critical: '#f43f5e',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
  info: '#34d399',
};

const NODE_FILL: Record<GraphNode['kind'], string> = {
  target: '#064e3b',
  tls: '#1e1b4b',
  mail: '#1e293b',
  policy: '#172554',
  dns: '#0f172a',
  other: '#0f172a',
};

export function ExposureGraphView({ graph }: ExposureGraphProps) {
  const [selectedId, setSelectedId] = useState<string | null>(graph.nodes[0]?.id ?? null);
  const selected = graph.nodes.find((n) => n.id === selectedId) ?? graph.nodes[0] ?? null;

  return (
    <div className="border border-slate-800 bg-slate-950 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-slate-200">
          Read-only exposure graph ({graph.nodes.length} nodes · {graph.edges.length} links)
        </span>
        <span className="text-slate-500">
          Click any node to inspect · Rendered directly from Gateway findings
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 items-start">
        <div className="lg:col-span-3 border border-slate-800 bg-slate-900/50 overflow-hidden">
          <svg
            viewBox="0 0 840 460"
            className="w-full h-auto block"
            role="img"
            aria-label="Read-only exposure graph showing target and discovered findings"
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
                  strokeWidth={1.5}
                />
              );
            })}

            {graph.nodes.map((node) => {
              const isRoot = node.kind === 'target';
              const isSelected = selected?.id === node.id;
              const stroke = NODE_STROKE[node.severity];
              const fill = NODE_FILL[node.kind];
              const boxWidth = isRoot ? 168 : 138;
              const boxHeight = isRoot ? 54 : 44;

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x - boxWidth / 2}, ${node.y - boxHeight / 2})`}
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
                    width={boxWidth}
                    height={boxHeight}
                    rx={4}
                    fill={fill}
                    stroke={isSelected ? '#f8fafc' : stroke}
                    strokeWidth={isSelected ? 2 : 1.25}
                  />
                  <text
                    x={boxWidth / 2}
                    y={isRoot ? 23 : 18}
                    textAnchor="middle"
                    fill="#f8fafc"
                    fontSize={isRoot ? 12 : 10.5}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                    fontWeight={isRoot ? 600 : 500}
                  >
                    {node.label.length > 20 ? `${node.label.slice(0, 17)}…` : node.label}
                  </text>
                  <text
                    x={boxWidth / 2}
                    y={isRoot ? 40 : 34}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize={9.5}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {node.sublabel.length > 22 ? `${node.sublabel.slice(0, 19)}…` : node.sublabel}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <aside className="border border-slate-800 bg-slate-900/70 p-4 text-xs space-y-2">
          <h3 className="font-semibold text-slate-200">Node inspector</h3>
          {selected ? (
            <dl className="space-y-1.5 font-mono">
              <div>
                <dt className="text-slate-500 font-sans">Label</dt>
                <dd className="text-slate-100 break-all">{selected.label}</dd>
              </div>
              <div>
                <dt className="text-slate-500 font-sans">Detail</dt>
                <dd className="text-slate-300 break-all">{selected.sublabel}</dd>
              </div>
              <div>
                <dt className="text-slate-500 font-sans">Category</dt>
                <dd className="text-slate-300">{selected.kind}</dd>
              </div>
              <div>
                <dt className="text-slate-500 font-sans">Severity</dt>
                <dd className="text-slate-300">{selected.severity}</dd>
              </div>
              <div>
                <dt className="text-slate-500 font-sans">Status</dt>
                <dd className="text-slate-300">{selected.status}</dd>
              </div>
              <div>
                <dt className="text-slate-500 font-sans">Source</dt>
                <dd className="text-slate-400 break-all">{selected.source}</dd>
              </div>
            </dl>
          ) : (
            <p className="text-slate-500">Select a node to view details.</p>
          )}
        </aside>
      </div>
    </div>
  );
}
