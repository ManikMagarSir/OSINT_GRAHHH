export type UserRole = 'owner' | 'admin';
export type TargetType = 'domain' | 'email' | 'username';

export interface PublicUser {
  id: string;
  email: string;
  role: UserRole;
  createdAt: string;
}

export interface TargetView {
  id: string;
  ownerId: string;
  type: TargetType;
  value: string;
  platform: string | null;
  verification: {
    isVerified: boolean;
    isExpired: boolean;
    status: 'unverified' | 'verified' | 'expired';
    verifiedAt: string | null;
    expiresAt: string | null;
  };
  createdAt: string;
}

export interface ChallengeResponse {
  challengeId: string;
  method: 'dns_txt' | 'email_otp' | 'profile_bio';
  recordName: string | null;
  token?: string;
  instructions: string;
  expiresAt: string;
  validityDaysAfterProof: number;
}

export interface AuditEntry {
  id: string;
  userId: string | null;
  action: string;
  targetId: string | null;
  detail: string | null;
  at: string;
}

export interface RankedFinding {
  id: string;
  type: string;
  value: string;
  source: string;
  confidence: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: string;
  platform: string | null;
  fixStep: string;
  rank: number;
}

export interface TargetReport {
  target: TargetView;
  generatedAt: string;
  format: string;
  findingsCount: number;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: RankedFinding[];
}

export interface GraphNode {
  id: string;
  label: string;
  sublabel: string;
  kind: 'target' | 'dns' | 'mail' | 'tls' | 'policy' | 'other';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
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

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code?: string,
  ) {
    super(message);
  }
}

async function request<T>(
  path: string,
  options: { method?: string; token?: string | null; body?: unknown } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method: options.method ?? 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new ApiError(0, 'Gateway API is unreachable. Start the gateway server and try again.');
  }

  const contentType = res.headers.get('content-type') || '';
  if (res.status === 204) {
    return undefined as T;
  }

  if (!contentType.includes('application/json')) {
    throw new ApiError(
      0,
      'Gateway API is not serving JSON at this origin. Run `npm run dev` or `docker compose up -d --build`.',
    );
  }

  const payload = (await res.json()) as Record<string, unknown>;
  if (!res.ok) {
    throw new ApiError(
      res.status,
      typeof payload.error === 'string' ? payload.error : `Request failed (${res.status}).`,
      typeof payload.code === 'string' ? payload.code : undefined,
    );
  }
  return payload as T;
}

export const gatewayApi = {
  authStatus: () =>
    request<{
      needsInitialSetup: boolean;
      setupTokenConfigured?: boolean;
      storageMode?: 'postgres' | 'local-dev';
    }>('/auth/status'),
  setupAdmin: (email: string, password: string, setupToken: string) =>
    request<{ token: string; expiresAt: string; user: PublicUser }>('/auth/setup', {
      method: 'POST',
      body: { email, password, setupToken },
    }),
  login: (email: string, password: string) =>
    request<{ token: string; expiresAt: string; user: PublicUser }>('/auth/login', {
      method: 'POST',
      body: { email, password },
    }),
  logout: (token: string) => request<void>('/auth/logout', { method: 'POST', token }),
  me: (token: string) => request<{ user: PublicUser }>('/auth/me', { token }),
  createUser: (token: string, email: string, password: string, role: UserRole) =>
    request<{ user: PublicUser }>('/auth/users', {
      method: 'POST',
      token,
      body: { email, password, role },
    }),

  listTargets: (token: string) => request<{ targets: TargetView[] }>('/targets', { token }),
  createTarget: (token: string, input: { type: TargetType; value: string; platform?: string }) =>
    request<{ target: TargetView }>('/targets', {
      method: 'POST',
      token,
      body: input,
    }),
  deleteTarget: (token: string, id: string) =>
    request<void>(`/targets/${encodeURIComponent(id)}`, { method: 'DELETE', token }),
  issueChallenge: (token: string, id: string) =>
    request<ChallengeResponse>(`/targets/${encodeURIComponent(id)}/verify/challenge`, {
      method: 'POST',
      token,
    }),
  verifyTarget: (token: string, id: string, code?: string) =>
    request<{ target: TargetView }>(`/targets/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
      token,
      body: code ? { code } : {},
    }),
  startScan: (
    token: string,
    id: string,
    input: { scanMode?: 'discovery' | 'vulnerability'; optInVulnerabilityScan?: boolean },
  ) =>
    request<{ mode?: string; findingsCount?: number; note?: string }>(
      `/targets/${encodeURIComponent(id)}/scans`,
      {
        method: 'POST',
        token,
        body: input,
      },
    ),
  getReport: (token: string, id: string) =>
    request<TargetReport>(`/targets/${encodeURIComponent(id)}/report`, { token }),
  getReportMarkdown: async (token: string, id: string): Promise<string> => {
    const res = await fetch(`/targets/${encodeURIComponent(id)}/report?format=markdown`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      throw new ApiError(res.status, `Markdown export failed (${res.status}).`);
    }
    return res.text();
  },
  getGraph: (token: string, id: string) =>
    request<ExposureGraph>(`/targets/${encodeURIComponent(id)}/graph`, { token }),
  listAuditLog: (token: string, limit = 100) =>
    request<{ entries: AuditEntry[] }>(`/audit-log?limit=${limit}`, { token }),
};
