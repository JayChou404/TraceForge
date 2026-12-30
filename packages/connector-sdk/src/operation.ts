import type { z } from 'zod';
import {
  type AuthExecutionContext,
  CompositeAuthRuntime,
  type OutboundRequest,
} from '@traceforge/auth-runtime';
import {
  ErrorCodes,
  type HttpMethod,
  type OperationMetadata,
  type PaginationStyle,
  TraceForgeError,
  zodToJsonSchemaSafe,
} from '@traceforge/core';
import { detectSecretLeaks, scrubKnownSecrets } from '@traceforge/storage';

export interface OperationBuildRequestResult {
  pathParams?: Record<string, string | number>;
  query?: Record<string, string | number | boolean | undefined>;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface OperationDefinition<
  TInput extends z.ZodType = z.ZodType,
  TOutput extends z.ZodType = z.ZodType,
> {
  readonly id: string;
  readonly method: HttpMethod;
  readonly pathTemplate: string;
  readonly summary: string;
  readonly requiresAuth: boolean;
  readonly requiresCustomSigner: boolean;
  readonly idempotent: boolean;
  readonly pagination: PaginationStyle;
  readonly maxRetries: number;
  readonly inputSchema: TInput;
  readonly outputSchema: TOutput;
  readonly buildRequest?: (input: z.infer<TInput>) => OperationBuildRequestResult;
  readonly parseResponse?: (rawBody: unknown, status: number, headers: Record<string, string>) => unknown;
}

export interface DefineOperationConfig<
  TInput extends z.ZodType,
  TOutput extends z.ZodType,
> {
  id: string;
  method: HttpMethod;
  pathTemplate: string;
  summary: string;
  requiresAuth?: boolean;
  requiresCustomSigner?: boolean;
  idempotent?: boolean;
  pagination?: PaginationStyle;
  maxRetries?: number;
  inputSchema: TInput;
  outputSchema: TOutput;
  buildRequest?: (input: z.infer<TInput>) => OperationBuildRequestResult;
  parseResponse?: (rawBody: unknown, status: number, headers: Record<string, string>) => unknown;
}

export function defineOperation<
  TInput extends z.ZodType,
  TOutput extends z.ZodType,
>(config: DefineOperationConfig<TInput, TOutput>): OperationDefinition<TInput, TOutput> {
  return {
    id: config.id,
    method: config.method,
    pathTemplate: config.pathTemplate,
    summary: config.summary,
    requiresAuth: config.requiresAuth ?? true,
    requiresCustomSigner: config.requiresCustomSigner ?? false,
    idempotent: config.idempotent ?? (config.method === 'GET' || config.method === 'PUT' || config.method === 'DELETE'),
    pagination: config.pagination ?? 'none',
    maxRetries: config.maxRetries ?? (config.method === 'GET' ? 2 : 0),
    inputSchema: config.inputSchema,
    outputSchema: config.outputSchema,
    buildRequest: config.buildRequest,
    parseResponse: config.parseResponse,
  };
}

export function getOperationMetadata(op: OperationDefinition): OperationMetadata {
  return {
    id: op.id,
    method: op.method,
    pathTemplate: op.pathTemplate,
    summary: op.summary,
    requiresAuth: op.requiresAuth,
    requiresCustomSigner: op.requiresCustomSigner,
    idempotent: op.idempotent,
    pagination: op.pagination,
    inputJsonSchema: zodToJsonSchemaSafe(op.inputSchema),
    outputJsonSchema: zodToJsonSchemaSafe(op.outputSchema),
  };
}

export function constructOutboundRequest<TInput extends z.ZodType>(
  op: OperationDefinition<TInput, z.ZodType>,
  validatedInput: z.infer<TInput>,
  baseUrl: string,
  defaultHeaders: Record<string, string>,
): OutboundRequest {
  const built: OperationBuildRequestResult = op.buildRequest
    ? op.buildRequest(validatedInput)
    : autoMapInputToRequest(op, validatedInput);

  let resolvedPath = op.pathTemplate;
  if (built.pathParams) {
    for (const [key, val] of Object.entries(built.pathParams)) {
      resolvedPath = resolvedPath.replace(`:${key}`, encodeURIComponent(String(val)));
    }
  }

  const normalizedBase = baseUrl.replace(/\/$/, '');
  const fullUrl = new URL(`${normalizedBase}${resolvedPath}`);
  if (built.query) {
    for (const [k, v] of Object.entries(built.query)) {
      if (v !== undefined) fullUrl.searchParams.set(k, String(v));
    }
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...defaultHeaders,
    ...(built.headers ?? {}),
  };

  let bodyText: string | undefined;
  if (built.body !== undefined && op.method !== 'GET' && op.method !== 'HEAD') {
    bodyText = typeof built.body === 'string' ? built.body : JSON.stringify(built.body);
    if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
      headers['Content-Type'] = 'application/json';
    }
  }

  return {
    method: op.method,
    url: fullUrl.toString(),
    path: fullUrl.pathname + fullUrl.search,
    headers,
    bodyText,
  };
}

function autoMapInputToRequest(
  op: OperationDefinition,
  input: unknown,
): OperationBuildRequestResult {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {};
  }
  const obj = { ...(input as Record<string, unknown>) };
  const pathParams: Record<string, string | number> = {};
  const paramMatches = op.pathTemplate.match(/:([a-zA-Z0-9_]+)/g) ?? [];
  for (const match of paramMatches) {
    const paramName = match.slice(1);
    const val = obj[paramName];
    if (typeof val === 'string' || typeof val === 'number') {
      pathParams[paramName] = val;
      delete obj[paramName];
    }
  }

  if (op.method === 'GET' || op.method === 'HEAD' || op.method === 'DELETE') {
    const query: Record<string, string | number | boolean | undefined> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        query[k] = v;
      }
    }
    return { pathParams, query };
  }

  return {
    pathParams,
    body: Object.keys(obj).length > 0 ? obj : undefined,
  };
}

async function sleep(ms: number): Promise<void> {
  await new Promise((r) => setTimeout(r, ms));
}

export async function executeOperation<
  TInput extends z.ZodType,
  TOutput extends z.ZodType,
>(
  op: OperationDefinition<TInput, TOutput>,
  rawInput: unknown,
  authCtx: AuthExecutionContext,
  options: {
    authRuntime: CompositeAuthRuntime;
    defaultHeaders: Record<string, string>;
    retryBaseDelayMs?: number;
  },
): Promise<z.infer<TOutput>> {
  const parsedInput = op.inputSchema.safeParse(rawInput);
  if (!parsedInput.success) {
    throw new TraceForgeError({
      code: ErrorCodes.VALIDATION_ERROR,
      message: `Invalid input for operation "${op.id}": ${parsedInput.error.message}`,
      recoverable: true,
      recoveryHints: ['Adjust input fields to match the operation Zod schema.'],
      details: { issues: parsedInput.error.issues },
    });
  }

  const effectiveBaseUrl = authCtx.overrideBaseUrl ?? authCtx.baseUrl;
  const req = constructOutboundRequest(
    op,
    parsedInput.data,
    effectiveBaseUrl,
    options.defaultHeaders,
  );

  const retryBaseDelayMs = options.retryBaseDelayMs ?? 150;
  let lastResponseStatus = 0;
  let lastBodyText = '';
  let attempt = 0;

  while (true) {
    const res = await options.authRuntime.executeWithAuth(req, authCtx, {
      skipAuth: !op.requiresAuth,
      requireCustomSigner: op.requiresCustomSigner,
    });

    lastResponseStatus = res.status;
    lastBodyText = res.bodyText;

    if (res.status === 429 || (res.status >= 502 && res.status <= 504)) {
      if (attempt < op.maxRetries) {
        attempt += 1;
        const retryAfterSec = Number(res.headers['retry-after']);
        const delayMs =
          Number.isFinite(retryAfterSec) && retryAfterSec > 0
            ? Math.min(retryAfterSec * 1000, 2000)
            : retryBaseDelayMs * Math.pow(2, attempt - 1);
        await sleep(delayMs);
        continue;
      }
      if (res.status === 429) {
        throw new TraceForgeError({
          code: ErrorCodes.UPSTREAM_RATE_LIMITED,
          message: `Upstream rate limited (429) on ${op.method} ${op.pathTemplate} after ${attempt} retries`,
          recoverable: true,
          recoveryHints: ['Wait briefly and retry with narrower filters or lower concurrency.'],
        });
      }
    }

    if (res.status === 401 || res.status === 403) {
      throw new TraceForgeError({
        code: ErrorCodes.AUTH_FAILED,
        message: `Upstream authentication/authorization rejected (${res.status}) on ${op.method} ${op.pathTemplate}`,
        recoverable: true,
        recoveryHints: [
          `Check connector credentials via: traceforge auth check ${authCtx.connectorId}`,
          'If CSRF or custom signer is required, verify auth.ts and vault secrets.',
        ],
        details: { status: res.status },
      });
    }

    if (res.status >= 400) {
      const knownSecrets = await authCtx.vault.getKnownSecretValues(authCtx.connectorId);
      const safeSnippet = scrubKnownSecrets(res.bodyText.slice(0, 400), knownSecrets);
      throw new TraceForgeError({
        code: ErrorCodes.UPSTREAM_HTTP_ERROR,
        message: `Upstream ${op.method} ${op.pathTemplate} failed with HTTP ${res.status}`,
        recoverable: res.status >= 500,
        recoveryHints:
          res.status === 404
            ? ['Verify the resource ID exists before retrying.']
            : res.status === 422 || res.status === 400
              ? ['Check required parameters and field constraints in the upstream error details.']
              : ['Retry after a short backoff or inspect upstream service health.'],
        details: { status: res.status, upstreamBody: safeSnippet },
      });
    }

    const rawParsed = res.bodyJson !== undefined ? res.bodyJson : res.bodyText;
    const candidate = op.parseResponse
      ? op.parseResponse(rawParsed, res.status, res.headers)
      : rawParsed;

    // Secret Leak Guard: verify no stored vault secret leaked into operation output
    const knownSecrets = await authCtx.vault.getKnownSecretValues(authCtx.connectorId);
    const serialized = JSON.stringify(candidate ?? '');
    const leaked = detectSecretLeaks(serialized, knownSecrets);
    if (leaked.length > 0) {
      throw new TraceForgeError({
        code: ErrorCodes.SECRET_LEAK_DETECTED,
        message: `Blocked operation "${op.id}" output because ${leaked.length} vault secret(s) appeared verbatim in the upstream response.`,
        recoverable: false,
        recoveryHints: [
          'Strip sensitive fields inside operation.parseResponse() or tool responseBudget.omitFields.',
        ],
      });
    }

    const validatedOutput = op.outputSchema.safeParse(candidate);
    if (!validatedOutput.success) {
      throw new TraceForgeError({
        code: ErrorCodes.SCHEMA_DRIFT_DETECTED,
        message: `Upstream response for "${op.id}" failed output Zod schema validation (possible API drift): ${validatedOutput.error.message}`,
        recoverable: true,
        recoveryHints: [
          `Run drift diagnosis: see .agents/skills/debug-auth-drift/SKILL.md and update operation "${op.id}" outputSchema.`,
        ],
        details: { issues: validatedOutput.error.issues, status: lastResponseStatus, preview: lastBodyText.slice(0, 200) },
      });
    }

    return validatedOutput.data;
  }
}
