import type { FindingRecord, FindingSeverity, TargetView } from './types';

export type GraphNodeKind = 'target' | 'dns' | 'mail' | 'tls' | 'http' | 'policy' | 'other';

export interface GraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: GraphNodeKind;
  severity: FindingSeverity;
  status: string;
  source: string;
  x: number;
  y: number;
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
}

export interface ExposureGraph {
  targetId: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

function classifyFinding(type: string): GraphNodeKind {
  const lower = type.toLowerCase();
  if (lower.startsWith('tls_')) return 'tls';
  if (lower.startsWith('http_')) return 'http';
  if (
    lower.startsWith('dns_mx') ||
    lower.startsWith('spf_') ||
    lower.startsWith('dmarc_') ||
    lower.startsWith('dkim_') ||
    lower.startsWith('bimi_')
  ) {
    return 'mail';
  }
  if (lower.startsWith('caa_') || lower.startsWith('dnssec_') || lower.startsWith('security_txt_')) {
    return 'policy';
  }
  if (lower.startsWith('dns_')) return 'dns';
  return 'other';
}

/**
 * Pure read-only radial graph layout generated directly from the Gateway's
 * PostgreSQL findings (replaces flowsint).
 */
export function buildExposureGraph(target: TargetView, findings: FindingRecord[]): ExposureGraph {
  const centerX = 420;
  const centerY = 230;
  const rootId = `target:${target.id}`;

  const nodes: GraphNode[] = [
    {
      id: rootId,
      label: target.value,
      sublabel: target.platform ? `${target.type} / ${target.platform}` : target.type,
      kind: 'target',
      severity: 'info',
      status: target.verification.status,
      source: 'gateway:verified_target',
      x: centerX,
      y: centerY,
    },
  ];

  const edges: GraphEdge[] = [];
  const count = findings.length;

  findings.forEach((finding, index) => {
    const angle = (2 * Math.PI * index) / Math.max(count, 1) - Math.PI / 2;
    const radiusX = count > 10 ? 290 : 240;
    const radiusY = count > 10 ? 170 : 145;
    const nodeId = `finding:${finding.id}`;
    const shortVal =
      finding.value.length > 26 ? `${finding.value.slice(0, 23)}…` : finding.value;

    nodes.push({
      id: nodeId,
      label: finding.type,
      sublabel: shortVal,
      kind: classifyFinding(finding.type),
      severity: finding.severity,
      status: finding.status,
      source: finding.source,
      x: Math.round(centerX + Math.cos(angle) * radiusX),
      y: Math.round(centerY + Math.sin(angle) * radiusY),
    });

    edges.push({
      id: `edge:${rootId}->${nodeId}`,
      from: rootId,
      to: nodeId,
      label: finding.type,
    });
  });

  return {
    targetId: target.id,
    nodes,
    edges,
  };
}
