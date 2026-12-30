import { z } from 'zod';

export const HttpMethodSchema = z.enum([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
]);
export type HttpMethod = z.infer<typeof HttpMethodSchema>;

export const CaptureSourceTypeSchema = z.enum([
  'playwright-auto',
  'cdp-attach',
  'electron-cdp',
  'persistent-profile',
  'desktop-proxy',
  'har',
  'curl',
  'openapi',
]);
export type CaptureSourceType = z.infer<typeof CaptureSourceTypeSchema>;

export const RawHttpExchangeSchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  durationMs: z.number().nonnegative().default(0),
  resourceType: z.string().default('xhr'),
  actionContext: z.string().optional(),
  initiatorUrl: z.string().optional(),
  request: z.object({
    method: HttpMethodSchema,
    url: z.string(),
    headers: z.record(z.string(), z.string()),
    query: z.record(z.string(), z.string()).default({}),
    bodyText: z.string().optional(),
    bodyJson: z.unknown().optional(),
    contentType: z.string().optional(),
  }),
  response: z.object({
    status: z.number().int(),
    statusText: z.string().default(''),
    headers: z.record(z.string(), z.string()),
    bodyText: z.string().optional(),
    bodyJson: z.unknown().optional(),
    contentType: z.string().optional(),
    byteLength: z.number().int().nonnegative().default(0),
  }),
});
export type RawHttpExchange = z.infer<typeof RawHttpExchangeSchema>;

/**
 * RawCapture MUST ONLY live inside gitignored `.traceforge/raw/`.
 * Never commit or send directly to an LLM.
 */
export const RawCaptureSchema = z.object({
  schemaVersion: z.literal('1.0'),
  captureId: z.string(),
  appId: z.string(),
  source: CaptureSourceTypeSchema,
  baseUrl: z.string(),
  capturedAt: z.string(),
  metadata: z.record(z.string(), z.unknown()).default({}),
  exchanges: z.array(RawHttpExchangeSchema),
});
export type RawCapture = z.infer<typeof RawCaptureSchema>;

export const SecretKindSchema = z.enum([
  'bearer_jwt',
  'bearer_token',
  'basic_auth',
  'cookie',
  'csrf_token',
  'api_key',
  'dynamic_signature',
  'password',
  'refresh_token',
  'pii_email',
  'pii_phone',
  'pii_id',
  'generic_secret',
]);
export type SecretKind = z.infer<typeof SecretKindSchema>;

export const RedactedSecretRefSchema = z.object({
  placeholder: z.string(), // e.g. "{{SECRET:bearer_jwt_1}}"
  kind: SecretKindSchema,
  nameHint: z.string().optional(), // e.g. cookie name "nd_csrf" or header "X-Corp-Signature"
  locations: z.array(z.string()), // e.g. ["req.header:authorization", "res.body:$.accessToken"]
  metadata: z
    .object({
      jwtAlg: z.string().optional(),
      jwtClaimKeys: z.array(z.string()).optional(),
      jwtTtlSeconds: z.number().optional(),
      cookieFlags: z.array(z.string()).optional(),
    })
    .optional(),
});
export type RedactedSecretRef = z.infer<typeof RedactedSecretRefSchema>;

export const SuspectedDynamicSignerSchema = z.object({
  signatureHeader: z.string(),
  companionHeaders: z.array(z.string()).default([]),
  observedEndpoints: z.array(z.string()),
  confidence: z.enum(['high', 'medium', 'low']),
  rationale: z.string(),
});
export type SuspectedDynamicSigner = z.infer<typeof SuspectedDynamicSignerSchema>;

export const AuthTopologySchema = z.object({
  detectedStrategies: z.array(
    z.enum([
      'none',
      'api-key',
      'bearer-jwt',
      'cookie-csrf',
      'oauth2-oidc',
      'browser-session-mfa',
      'custom-signer',
    ]),
  ),
  loginEndpoints: z.array(z.string()).default([]),
  refreshEndpoints: z.array(z.string()).default([]),
  csrfBindings: z
    .array(
      z.object({
        sourceCookie: z.string().optional(),
        sourceHeader: z.string().optional(),
        sourceJsonPath: z.string().optional(),
        targetHeader: z.string(),
      }),
    )
    .default([]),
  sessionCookieNames: z.array(z.string()).default([]),
  authHeaders: z.array(z.string()).default([]),
  suspectedDynamicSigners: z.array(SuspectedDynamicSignerSchema).default([]),
});
export type AuthTopology = z.infer<typeof AuthTopologySchema>;

/**
 * SanitizedTraceBundle is safe to inspect by LLMs/Coding Agents
 * and safe to commit as deterministic L1 offline replay fixtures.
 */
export const SanitizedTraceBundleSchema = z.object({
  schemaVersion: z.literal('1.0'),
  bundleId: z.string(),
  sourceCaptureId: z.string(),
  appId: z.string(),
  baseUrl: z.string(),
  redactedAt: z.string(),
  redactionSummary: z.object({
    totalExchanges: z.number().int().nonnegative(),
    totalReplacements: z.number().int().nonnegative(),
    secretsByKind: z.record(z.string(), z.number().int().nonnegative()),
  }),
  secretRefs: z.array(RedactedSecretRefSchema),
  authTopology: AuthTopologySchema,
  exchanges: z.array(RawHttpExchangeSchema),
});
export type SanitizedTraceBundle = z.infer<typeof SanitizedTraceBundleSchema>;
