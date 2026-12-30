import { z } from 'zod';

export const PIPELINE_STAGES = [
  'INIT',
  'CAPTURED',
  'REDACTED',
  'ANALYZED',
  'AUTH_CONFIGURED',
  'SCAFFOLDED',
  'VERIFIED_L0',
  'VERIFIED_L1',
  'VERIFIED_L2',
  'READY_FOR_DEPLOY',
  'DEPLOYED',
] as const;

export const PipelineStageSchema = z.enum(PIPELINE_STAGES);
export type PipelineStage = z.infer<typeof PipelineStageSchema>;

export const VerificationTierSchema = z.enum(['L0', 'L1', 'L2', 'L3']);
export type VerificationTier = z.infer<typeof VerificationTierSchema>;

export const VerificationCheckResultSchema = z.object({
  id: z.string(),
  tier: VerificationTierSchema,
  name: z.string(),
  passed: z.boolean(),
  skipped: z.boolean().default(false),
  durationMs: z.number().nonnegative(),
  message: z.string(),
  details: z.record(z.string(), z.unknown()).optional(),
});
export type VerificationCheckResult = z.infer<typeof VerificationCheckResultSchema>;

export const VerificationReportSchema = z.object({
  connectorId: z.string(),
  tiersRun: z.array(VerificationTierSchema),
  passed: z.boolean(),
  executedAt: z.string(),
  summary: z.object({
    total: z.number().int().nonnegative(),
    passed: z.number().int().nonnegative(),
    failed: z.number().int().nonnegative(),
    skipped: z.number().int().nonnegative(),
  }),
  checks: z.array(VerificationCheckResultSchema),
});
export type VerificationReport = z.infer<typeof VerificationReportSchema>;

export const DriftItemSchema = z.object({
  endpoint: z.string(),
  severity: z.enum(['breaking', 'warning', 'info']),
  category: z.enum(['missing_endpoint', 'new_endpoint', 'schema_mismatch', 'auth_changed', 'status_changed']),
  message: z.string(),
  suggestedFix: z.string(),
});
export type DriftItem = z.infer<typeof DriftItemSchema>;

export const DriftReportSchema = z.object({
  connectorId: z.string(),
  checkedAt: z.string(),
  hasBreakingDrift: z.boolean(),
  items: z.array(DriftItemSchema),
});
export type DriftReport = z.infer<typeof DriftReportSchema>;

export const PipelineStateSchema = z.object({
  appId: z.string(),
  baseUrl: z.string().optional(),
  stage: PipelineStageSchema,
  createdAt: z.string(),
  updatedAt: z.string(),
  artifacts: z.object({
    rawCapturePath: z.string().optional(),
    sanitizedBundlePath: z.string().optional(),
    analysisReportPath: z.string().optional(),
    connectorDir: z.string().optional(),
    lastVerificationReport: VerificationReportSchema.optional(),
  }),
  history: z.array(
    z.object({
      stage: PipelineStageSchema,
      timestamp: z.string(),
      note: z.string(),
    }),
  ),
});
export type PipelineState = z.infer<typeof PipelineStateSchema>;
