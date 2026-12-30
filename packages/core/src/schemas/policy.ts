import { z } from 'zod';
import { IdentityScopeSchema, RiskLevelSchema } from './connector.js';

export const PolicyActionSchema = z.enum(['allow', 'deny', 'dry_run', 'require_approval']);
export type PolicyAction = z.infer<typeof PolicyActionSchema>;

export const RateLimitConfigSchema = z.object({
  maxRequests: z.number().int().positive().default(60),
  windowMs: z.number().int().positive().default(60_000),
});
export type RateLimitConfig = z.infer<typeof RateLimitConfigSchema>;

export const ToolPolicyRuleSchema = z.object({
  connectorId: z.string().default('*'),
  toolName: z.string().default('*'),
  riskLevel: RiskLevelSchema.optional(),
  action: PolicyActionSchema,
  rateLimit: RateLimitConfigSchema.optional(),
  maxResponseBytes: z.number().int().positive().optional(),
  reason: z.string().optional(),
});
export type ToolPolicyRule = z.infer<typeof ToolPolicyRuleSchema>;

export const ApprovalStatusSchema = z.enum([
  'pending',
  'approved',
  'rejected',
  'executed',
  'failed',
  'expired',
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const ApprovalTicketSchema = z.object({
  ticketId: z.string(),
  connectorId: z.string(),
  toolName: z.string(),
  riskLevel: RiskLevelSchema,
  callerId: z.string(),
  identityScope: IdentityScopeSchema,
  subjectId: z.string(),
  redactedArgs: z.record(z.string(), z.unknown()),
  rawArgsEncrypted: z.string().optional(),
  status: ApprovalStatusSchema,
  reason: z.string().optional(),
  decidedBy: z.string().optional(),
  decisionNote: z.string().optional(),
  executionResult: z.unknown().optional(),
  createdAt: z.string(),
  updatedAt: z.string(),
  expiresAt: z.string(),
});
export type ApprovalTicket = z.infer<typeof ApprovalTicketSchema>;

export const AuditLogEntrySchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  connectorId: z.string(),
  toolName: z.string(),
  riskLevel: RiskLevelSchema,
  surface: z.enum(['mcp-http', 'mcp-stdio', 'rest', 'cli', 'playground', 'approval', 'verifier']),
  callerId: z.string(),
  identityScope: IdentityScopeSchema,
  subjectId: z.string(),
  policyAction: PolicyActionSchema,
  dryRun: z.boolean(),
  approvalTicketId: z.string().optional(),
  status: z.enum(['success', 'error', 'pending_approval', 'denied', 'dry_run']),
  errorCode: z.string().optional(),
  durationMs: z.number().nonnegative(),
  redactedArgs: z.record(z.string(), z.unknown()),
  responseBytes: z.number().int().nonnegative().default(0),
});
export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;
