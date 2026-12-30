import type { AuditLogEntry, IdentityScope } from '@traceforge/core';

export interface ToolInvocationRequest {
  connectorId: string;
  toolName: string;
  input: Record<string, unknown>;
  surface: AuditLogEntry['surface'];
  callerId?: string;
  identityScope?: IdentityScope;
  subjectId?: string;
  dryRun?: boolean;
  approvalTicketId?: string;
}

export interface ToolInvocationOutcome {
  ok: boolean;
  status: 'success' | 'dry_run' | 'pending_approval' | 'denied' | 'error';
  data?: unknown;
  approvalTicketId?: string;
  approvalReviewUrl?: string;
  error?: {
    code: string;
    message: string;
    recoverable: boolean;
    recoveryHints: string[];
  };
  truncated?: boolean;
  durationMs: number;
}

export type ToolInvokeFn = (req: ToolInvocationRequest) => Promise<ToolInvocationOutcome>;
