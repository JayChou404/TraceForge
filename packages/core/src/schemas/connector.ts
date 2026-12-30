import { z } from 'zod';
import { AuthTopologySchema, HttpMethodSchema } from './trace.js';

export const RiskLevelSchema = z.enum(['read', 'write', 'destructive']);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const IdentityScopeSchema = z.enum(['operator', 'per-user', 'service-account']);
export type IdentityScope = z.infer<typeof IdentityScopeSchema>;

export const AuthStrategyTypeSchema = z.enum([
  'none',
  'api-key',
  'bearer-jwt',
  'cookie-csrf',
  'oauth2-oidc',
  'browser-session-mfa',
  'custom-signer',
]);
export type AuthStrategyType = z.infer<typeof AuthStrategyTypeSchema>;

export const TransportConfigSchema = z.object({
  timeoutMs: z.number().int().positive().default(15_000),
  proxyUrl: z.string().optional(),
  noProxy: z.array(z.string()).default([]),
  caCertPath: z.string().optional(),
  caPem: z.string().optional(),
  clientCertPath: z.string().optional(),
  clientKeyPath: z.string().optional(),
  clientKeyPassphrase: z.string().optional(),
  rejectUnauthorized: z.boolean().default(true),
});
export type TransportConfig = z.infer<typeof TransportConfigSchema>;

export const ResponseBudgetSchema = z.object({
  maxBytes: z.number().int().positive().default(32_768),
  maxItems: z.number().int().positive().default(25),
  pickFields: z.array(z.string()).optional(),
  omitFields: z.array(z.string()).optional(),
});
export type ResponseBudget = z.infer<typeof ResponseBudgetSchema>;

export const ConnectorAuthConfigSchema = z.object({
  strategies: z.array(AuthStrategyTypeSchema).min(1),
  identityModes: z.array(IdentityScopeSchema).min(1).default(['operator']),
  defaultIdentityMode: IdentityScopeSchema.default('operator'),
  loginPath: z.string().optional(),
  refreshPath: z.string().optional(),
  healthCheckPath: z.string().optional(),
  csrfCookieName: z.string().optional(),
  csrfHeaderName: z.string().optional(),
  apiKeyHeaderName: z.string().optional(),
  requiresCustomSigner: z.boolean().default(false),
  mfaSupported: z.boolean().default(false),
});
export type ConnectorAuthConfig = z.infer<typeof ConnectorAuthConfigSchema>;

export const AppKindSchema = z.enum(['web', 'windows-desktop', 'electron', 'hybrid']);
export type AppKind = z.infer<typeof AppKindSchema>;

export const DesktopDriverCapabilitySchema = z.object({
  driverName: z.string(),
  platform: z.enum(['windows-uia', 'macos-ax', 'custom']),
  endpointUrl: z.string().url().optional(),
  processName: z.string().optional(),
  windowTitlePattern: z.string().optional(),
});
export type DesktopDriverCapability = z.infer<typeof DesktopDriverCapabilitySchema>;

export const ConnectorManifestSchema = z.object({
  id: z
    .string()
    .regex(/^[a-z][a-z0-9-]{1,48}$/, 'Connector ID must be kebab-case lowercase (2-49 chars)'),
  name: z.string().min(1),
  version: z.string().regex(/^\d+\.\d+\.\d+/, 'Version must be semver'),
  description: z.string().min(10),
  appKind: AppKindSchema.default('web'),
  baseUrl: z.string().url(),
  defaultHeaders: z.record(z.string(), z.string()).default({}),
  tags: z.array(z.string()).default([]),
  owner: z.string().default('platform-agent'),
  auth: ConnectorAuthConfigSchema,
  transport: TransportConfigSchema.optional(),
  desktopDriver: DesktopDriverCapabilitySchema.optional(),
});
export type ConnectorManifest = z.infer<typeof ConnectorManifestSchema>;

export const PaginationStyleSchema = z.enum(['none', 'offset', 'page', 'cursor']);
export type PaginationStyle = z.infer<typeof PaginationStyleSchema>;

export const OperationMetadataSchema = z.object({
  id: z.string().regex(/^[a-z][a-zA-Z0-9_]*$/),
  method: HttpMethodSchema,
  pathTemplate: z.string().startsWith('/'),
  summary: z.string().min(3),
  requiresAuth: z.boolean().default(true),
  requiresCustomSigner: z.boolean().default(false),
  idempotent: z.boolean().default(false),
  pagination: PaginationStyleSchema.default('none'),
  inputJsonSchema: z.record(z.string(), z.unknown()),
  outputJsonSchema: z.record(z.string(), z.unknown()),
});
export type OperationMetadata = z.infer<typeof OperationMetadataSchema>;

export const ToolMetadataSchema = z.object({
  name: z
    .string()
    .regex(/^[a-z][a-z0-9_]{1,63}$/, 'Tool name must be snake_case lowercase'),
  description: z.string().min(12),
  riskLevel: RiskLevelSchema,
  idempotent: z.boolean(),
  supportsDryRun: z.boolean(),
  operationsUsed: z.array(z.string()).default([]),
  responseBudget: ResponseBudgetSchema.optional(),
  inputJsonSchema: z.record(z.string(), z.unknown()),
  outputJsonSchema: z.record(z.string(), z.unknown()),
});
export type ToolMetadata = z.infer<typeof ToolMetadataSchema>;

export const EndpointClusterSchema = z.object({
  id: z.string(),
  method: HttpMethodSchema,
  pathTemplate: z.string(),
  pathParams: z.array(z.string()),
  queryParams: z.array(z.string()),
  sampleCount: z.number().int().positive(),
  statusCodes: z.array(z.number().int()),
  requiresAuth: z.boolean(),
  requiresCustomSigner: z.boolean(),
  suggestedRiskLevel: RiskLevelSchema,
  paginationStyle: PaginationStyleSchema,
  requestJsonSchema: z.record(z.string(), z.unknown()).optional(),
  responseJsonSchema: z.record(z.string(), z.unknown()).optional(),
  sampleActions: z.array(z.string()).default([]),
  isAuthEndpoint: z.boolean().default(false),
});
export type EndpointCluster = z.infer<typeof EndpointClusterSchema>;

export const BlueprintToolDraftSchema = z.object({
  name: z.string(),
  description: z.string(),
  riskLevel: RiskLevelSchema,
  idempotent: z.boolean(),
  supportsDryRun: z.boolean(),
  operationIds: z.array(z.string()),
  suggestedOmitFields: z.array(z.string()).default([]),
});
export type BlueprintToolDraft = z.infer<typeof BlueprintToolDraftSchema>;

export const AnalysisReportSchema = z.object({
  schemaVersion: z.literal('1.0'),
  appId: z.string(),
  baseUrl: z.string(),
  bundleId: z.string(),
  analyzedAt: z.string(),
  mode: z.enum(['deterministic', 'llm-refined']),
  llmModelUsed: z.string().optional(),
  noiseFilterSummary: z.object({
    totalExchanges: z.number().int().nonnegative(),
    keptExchanges: z.number().int().nonnegative(),
    droppedExchanges: z.number().int().nonnegative(),
    droppedByReason: z.record(z.string(), z.number().int().nonnegative()),
  }),
  authTopology: AuthTopologySchema,
  endpoints: z.array(EndpointClusterSchema),
  recommendedTools: z.array(BlueprintToolDraftSchema),
});
export type AnalysisReport = z.infer<typeof AnalysisReportSchema>;
