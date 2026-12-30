export interface OverviewStats {
  connectorsCount: number;
  totalTools: number;
  riskBreakdown: { read: number; write: number; destructive: number };
  configuredCredentials: number;
  pendingApprovals: number;
  recentInvocations: number;
  activePipelines: number;
}

export interface ToolMeta {
  name: string;
  description: string;
  riskLevel: 'read' | 'write' | 'destructive';
  idempotent: boolean;
  supportsDryRun: boolean;
  inputJsonSchema: Record<string, unknown>;
}

export interface CredentialMeta {
  connectorId: string;
  scope: 'operator' | 'per-user' | 'service-account';
  subjectId: string;
  strategy: string;
  secretKeys: string[];
  health: 'healthy' | 'expiring' | 'expired' | 'mfa_required' | 'unknown';
  healthMessage?: string;
  expiresAt?: string;
  updatedAt: string;
}

export interface ConnectorItem {
  manifest: {
    id: string;
    name: string;
    version: string;
    description: string;
    appKind: string;
    baseUrl: string;
    auth: {
      strategies: string[];
      identityModes: string[];
      defaultIdentityMode: string;
      requiresCustomSigner: boolean;
      mfaSupported: boolean;
    };
  };
  operations: Array<{ id: string; method: string; pathTemplate: string }>;
  tools: ToolMeta[];
  loadedAt: string;
  credentials: CredentialMeta[];
}

export interface ApprovalTicketItem {
  ticketId: string;
  connectorId: string;
  toolName: string;
  riskLevel: 'read' | 'write' | 'destructive';
  callerId: string;
  identityScope: string;
  subjectId: string;
  redactedArgs: Record<string, unknown>;
  status: 'pending' | 'approved' | 'rejected' | 'executed' | 'failed' | 'expired';
  reason?: string;
  decidedBy?: string;
  decisionNote?: string;
  executionResult?: unknown;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLogItem {
  id: string;
  timestamp: string;
  connectorId: string;
  toolName: string;
  riskLevel: 'read' | 'write' | 'destructive';
  surface: string;
  callerId: string;
  identityScope: string;
  subjectId: string;
  policyAction: string;
  dryRun: boolean;
  status: string;
  errorCode?: string;
  durationMs: number;
  responseBytes: number;
}

export interface PipelineItem {
  appId: string;
  baseUrl?: string;
  stage: string;
  updatedAt: string;
  history: Array<{ stage: string; timestamp: string; note: string }>;
}

async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  return (await res.json()) as T;
}

export const consoleApi = {
  getOverview: () =>
    apiJson<{ ok: boolean; stats: OverviewStats; gatewayUrl: string }>('/admin/api/overview'),
  getConnectors: () =>
    apiJson<{ ok: boolean; connectors: ConnectorItem[] }>('/admin/api/connectors'),
  reloadConnectors: () =>
    apiJson<{ ok: boolean; report: { loaded: string[]; failed: Array<{ dir: string; error: string }> } }>(
      '/admin/api/connectors/reload',
      { method: 'POST' },
    ),
  getVault: () =>
    apiJson<{ ok: boolean; credentials: CredentialMeta[] }>('/admin/api/vault'),
  saveCredential: (payload: {
    connectorId: string;
    scope: string;
    subjectId: string;
    strategy: string;
    secrets: Record<string, string>;
  }) => apiJson<{ ok: boolean; credential: CredentialMeta }>('/admin/api/vault', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  checkHealth: (connectorId: string, scope?: string, subjectId?: string) =>
    apiJson<{ ok: boolean; health?: { status: string; message: string; mfaReauthHint?: string }; error?: string }>(
      `/admin/api/vault/${encodeURIComponent(connectorId)}/health`,
      { method: 'POST', body: JSON.stringify({ scope, subjectId }) },
    ),
  invokePlayground: (payload: {
    connectorId: string;
    toolName: string;
    input: Record<string, unknown>;
    dryRun: boolean;
    subjectId?: string;
  }) =>
    apiJson<Record<string, unknown>>('/admin/api/playground/invoke', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getApprovals: () =>
    apiJson<{ ok: boolean; tickets: ApprovalTicketItem[] }>('/admin/api/approvals'),
  approveTicket: (ticketId: string, note: string) =>
    apiJson<{ ok: boolean; ticket?: ApprovalTicketItem; outcome?: unknown; error?: string }>(
      `/admin/api/approvals/${encodeURIComponent(ticketId)}/approve`,
      { method: 'POST', body: JSON.stringify({ decidedBy: 'console-admin', note }) },
    ),
  rejectTicket: (ticketId: string, note: string) =>
    apiJson<{ ok: boolean; ticket?: ApprovalTicketItem; error?: string }>(
      `/admin/api/approvals/${encodeURIComponent(ticketId)}/reject`,
      { method: 'POST', body: JSON.stringify({ decidedBy: 'console-admin', note }) },
    ),
  getAudit: (connectorId?: string) =>
    apiJson<{ ok: boolean; logs: AuditLogItem[] }>(
      `/admin/api/audit${connectorId ? `?connectorId=${encodeURIComponent(connectorId)}` : ''}`,
    ),
  getPipelines: () =>
    apiJson<{ ok: boolean; pipelines: PipelineItem[] }>('/admin/api/pipelines'),
};
