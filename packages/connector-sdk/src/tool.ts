import type { z } from 'zod';
import {
  type AuthExecutionContext,
  CompositeAuthRuntime,
} from '@traceforge/auth-runtime';
import {
  type DesktopDriverCapability,
  ErrorCodes,
  type ResponseBudget,
  type RiskLevel,
  type ToolMetadata,
  TraceForgeError,
  toTraceForgeError,
  zodToJsonSchemaSafe,
} from '@traceforge/core';
import { type DesktopDriverAdapter, getDesktopDriver } from './desktop-driver.js';
import {
  constructOutboundRequest,
  executeOperation,
  type OperationDefinition,
} from './operation.js';
import { shapeResponseForAgent } from './response-shaper.js';

export interface ToolDryRunPlan {
  dryRun: true;
  toolName: string;
  riskLevel: RiskLevel;
  summary: string;
  plannedRequests: Array<{
    operationId: string;
    method: string;
    url: string;
    hasBody: boolean;
  }>;
}

export interface ToolExecutionContext {
  readonly connectorId: string;
  readonly dryRun: boolean;
  readonly identityScope: AuthExecutionContext['identityScope'];
  readonly subjectId: string;
  callOperation<TIn extends z.ZodType, TOut extends z.ZodType>(
    op: OperationDefinition<TIn, TOut>,
    input: z.infer<TIn>,
  ): Promise<z.infer<TOut>>;
  planOperation<TIn extends z.ZodType>(
    op: OperationDefinition<TIn, z.ZodType>,
    input: z.infer<TIn>,
  ): { operationId: string; method: string; url: string; hasBody: boolean };
  getDesktopDriver(): { driver: DesktopDriverAdapter; capability: DesktopDriverCapability };
}

export interface ToolDefinition<
  TInput extends z.ZodType = z.ZodType,
  TOutput extends z.ZodType = z.ZodType,
> {
  readonly name: string;
  readonly description: string;
  readonly riskLevel: RiskLevel;
  readonly idempotent: boolean;
  readonly supportsDryRun: boolean;
  readonly operationsUsed: string[];
  readonly responseBudget?: Partial<ResponseBudget>;
  readonly inputSchema: TInput;
  readonly outputSchema: TOutput;
  readonly handler: (input: z.infer<TInput>, ctx: ToolExecutionContext) => Promise<z.infer<TOutput>>;
  readonly dryRunHandler?: (input: z.infer<TInput>, ctx: ToolExecutionContext) => Promise<ToolDryRunPlan> | ToolDryRunPlan;
}

export interface DefineToolConfig<
  TInput extends z.ZodType,
  TOutput extends z.ZodType,
> {
  name: string;
  description: string;
  riskLevel: RiskLevel;
  idempotent?: boolean;
  supportsDryRun?: boolean;
  operationsUsed?: string[];
  responseBudget?: Partial<ResponseBudget>;
  inputSchema: TInput;
  outputSchema: TOutput;
  handler: (input: z.infer<TInput>, ctx: ToolExecutionContext) => Promise<z.infer<TOutput>>;
  dryRunHandler?: (input: z.infer<TInput>, ctx: ToolExecutionContext) => Promise<ToolDryRunPlan> | ToolDryRunPlan;
}

export function defineTool<
  TInput extends z.ZodType,
  TOutput extends z.ZodType,
>(config: DefineToolConfig<TInput, TOutput>): ToolDefinition<TInput, TOutput> {
  if (!/^[a-z][a-z0-9_]{1,63}$/.test(config.name)) {
    throw new TraceForgeError({
      code: ErrorCodes.INVALID_CONFIGURATION,
      message: `Tool name "${config.name}" must be snake_case lowercase (2-64 chars).`,
      recoverable: true,
    });
  }
  if (config.description.trim().length < 12) {
    throw new TraceForgeError({
      code: ErrorCodes.INVALID_CONFIGURATION,
      message: `Tool "${config.name}" description must be at least 12 characters for reliable LLM tool selection.`,
      recoverable: true,
    });
  }

  return {
    name: config.name,
    description: config.description,
    riskLevel: config.riskLevel,
    idempotent: config.idempotent ?? config.riskLevel === 'read',
    supportsDryRun: config.supportsDryRun ?? config.riskLevel !== 'read',
    operationsUsed: config.operationsUsed ?? [],
    responseBudget: config.responseBudget,
    inputSchema: config.inputSchema,
    outputSchema: config.outputSchema,
    handler: config.handler,
    dryRunHandler: config.dryRunHandler,
  };
}

export function getToolMetadata(tool: ToolDefinition): ToolMetadata {
  return {
    name: tool.name,
    description: tool.description,
    riskLevel: tool.riskLevel,
    idempotent: tool.idempotent,
    supportsDryRun: tool.supportsDryRun,
    operationsUsed: tool.operationsUsed,
    responseBudget: tool.responseBudget
      ? {
          maxBytes: tool.responseBudget.maxBytes ?? 32_768,
          maxItems: tool.responseBudget.maxItems ?? 25,
          pickFields: tool.responseBudget.pickFields,
          omitFields: tool.responseBudget.omitFields,
        }
      : undefined,
    inputJsonSchema: zodToJsonSchemaSafe(tool.inputSchema),
    outputJsonSchema: zodToJsonSchemaSafe(tool.outputSchema),
  };
}

export interface ToolRunResult {
  ok: true;
  data: unknown;
  truncated: boolean;
  byteLength: number;
  dryRun: boolean;
}

export async function executeTool(
  tool: ToolDefinition,
  rawInput: unknown,
  authCtx: AuthExecutionContext,
  options: {
    authRuntime: CompositeAuthRuntime;
    defaultHeaders: Record<string, string>;
    dryRun?: boolean;
    maxResponseBytesOverride?: number;
    desktopDriverCapability?: DesktopDriverCapability;
    retryBaseDelayMs?: number;
  },
): Promise<ToolRunResult> {
  const parsedInput = tool.inputSchema.safeParse(rawInput ?? {});
  if (!parsedInput.success) {
    throw new TraceForgeError({
      code: ErrorCodes.VALIDATION_ERROR,
      message: `Invalid arguments for tool "${tool.name}": ${parsedInput.error.message}`,
      recoverable: true,
      recoveryHints: ['Check required fields and types in the tool input schema.'],
      details: { issues: parsedInput.error.issues },
    });
  }

  const isDryRun = Boolean(options.dryRun);
  const plannedRequests: ToolDryRunPlan['plannedRequests'] = [];

  const ctx: ToolExecutionContext = {
    connectorId: authCtx.connectorId,
    dryRun: isDryRun,
    identityScope: authCtx.identityScope,
    subjectId: authCtx.subjectId,
    async callOperation(op, input) {
      if (isDryRun && tool.riskLevel !== 'read') {
        const plan = ctx.planOperation(op, input);
        plannedRequests.push(plan);
        throw new DryRunShortCircuit(plan);
      }
      return executeOperation(op, input, authCtx, {
        authRuntime: options.authRuntime,
        defaultHeaders: options.defaultHeaders,
        retryBaseDelayMs: options.retryBaseDelayMs,
      });
    },
    planOperation(op, input) {
      const validated = op.inputSchema.parse(input);
      const req = constructOutboundRequest(
        op,
        validated,
        authCtx.overrideBaseUrl ?? authCtx.baseUrl,
        options.defaultHeaders,
      );
      return {
        operationId: op.id,
        method: req.method,
        url: req.url,
        hasBody: req.bodyText !== undefined,
      };
    },
    getDesktopDriver() {
      if (!options.desktopDriverCapability) {
        throw new TraceForgeError({
          code: ErrorCodes.INVALID_CONFIGURATION,
          message: `Connector "${authCtx.connectorId}" has no desktopDriver configured in manifest.`,
          recoverable: true,
        });
      }
      return {
        driver: getDesktopDriver(options.desktopDriverCapability.driverName),
        capability: options.desktopDriverCapability,
      };
    },
  };

  try {
    if (isDryRun && tool.dryRunHandler) {
      const plan = await tool.dryRunHandler(parsedInput.data, ctx);
      const serialized = JSON.stringify(plan);
      return {
        ok: true,
        data: plan,
        truncated: false,
        byteLength: Buffer.byteLength(serialized, 'utf8'),
        dryRun: true,
      };
    }

    const rawResult = await tool.handler(parsedInput.data, ctx);
    const budget: Partial<ResponseBudget> = {
      ...tool.responseBudget,
      ...(options.maxResponseBytesOverride
        ? {
            maxBytes: Math.min(
              tool.responseBudget?.maxBytes ?? options.maxResponseBytesOverride,
              options.maxResponseBytesOverride,
            ),
          }
        : {}),
    };
    const shaped = shapeResponseForAgent(rawResult, budget);
    return {
      ok: true,
      data: shaped.data,
      truncated: shaped.truncated,
      byteLength: shaped.byteLength,
      dryRun: isDryRun,
    };
  } catch (err) {
    if (err instanceof DryRunShortCircuit) {
      const plan: ToolDryRunPlan = {
        dryRun: true,
        toolName: tool.name,
        riskLevel: tool.riskLevel,
        summary: `Dry-run validated inputs for ${tool.riskLevel} tool "${tool.name}" without mutating upstream state.`,
        plannedRequests,
      };
      const serialized = JSON.stringify(plan);
      return {
        ok: true,
        data: plan,
        truncated: false,
        byteLength: Buffer.byteLength(serialized, 'utf8'),
        dryRun: true,
      };
    }
    throw toTraceForgeError(err);
  }
}

class DryRunShortCircuit {
  constructor(public readonly plan: ToolDryRunPlan['plannedRequests'][number]) {}
}
