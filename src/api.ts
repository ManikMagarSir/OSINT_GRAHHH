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

export interface FindingItem {
  id: string;
  targetId: string;
  type: string;
  value: string;
  source: string;
  firstSeen: string;
  lastSeen: string;
  confidence: string;
  severity: string;
  status: string;
  platform: string | null;
}

export interface TargetReport {
  target: TargetView;
  generatedAt: string;
  format: string;
  note: string;
  findingsCount: number;
  findings: FindingItem[];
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
    throw new ApiError(0, 'Gateway API is unreachable. Ensure pins are resolved, PostgreSQL is up, and the gateway server is running.');
  }

  const contentType = res.headers.get('content-type') || '';
  if (res.status === 204) {
    return undefined as T;
  }

  if (!contentType.includes('application/json')) {
    throw new ApiError(
      0,
      'Gateway API is not serving JSON at this origin. Start the gateway server with resolved dependency pins and PostgreSQL.',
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
  authStatus: () => request<{ needsInitialSetup: boolean }>('/auth/status'),
  setupAdmin: (email: string, password: string) =>
    request<{ token: string; expiresAt: string; user: PublicUser }>('/auth/setup', {
      method: 'POST',
      body: { email, password },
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
    request<Record<string, unknown>>(`/targets/${encodeURIComponent(id)}/scans`, {
      method: 'POST',
      token,
      body: input,
    }),
  getFindings: (token: string, id: string) =>
    request<{ targetId: string; findings: FindingItem[] }>(
      `/targets/${encodeURIComponent(id)}/findings`,
      { token },
    ),
  getReport: (token: string, id: string) =>
    request<TargetReport>(`/targets/${encodeURIComponent(id)}/report`, { token }),
  listAuditLog: (token: string, limit = 100) =>
    request<{ entries: AuditEntry[] }>(`/audit-log?limit=${limit}`, { token }),
};
