import type { ConnectorDefinition } from '@traceforge/connector-sdk';
import { getToolMetadata } from '@traceforge/connector-sdk';

export interface OpenApiExportOptions {
  title?: string;
  version?: string;
  serverUrl?: string;
}

/**
 * Generates an OpenAPI 3.1.0 specification from one or more canonical Connectors
 * so any internal Function-Calling / REST Agent platform (Dify, Coze, LangGraph, custom)
 * can auto-discover and invoke tools safely.
 */
export function generateOpenApiSpec(
  connectors: ConnectorDefinition[],
  options?: OpenApiExportOptions,
): Record<string, unknown> {
  const paths: Record<string, unknown> = {};

  for (const connector of connectors) {
    const cid = connector.manifest.id;
    for (const tool of connector.tools) {
      const meta = getToolMetadata(tool);
      const routePath = `/api/v1/apps/${cid}/tools/${meta.name}`;

      paths[routePath] = {
        post: {
          operationId: `${cid}_${meta.name}`,
          tags: [connector.manifest.name],
          summary: meta.description,
          'x-traceforge-connector': cid,
          'x-traceforge-risk': meta.riskLevel,
          'x-traceforge-idempotent': meta.idempotent,
          'x-traceforge-supports-dry-run': meta.supportsDryRun,
          parameters: [
            {
              name: 'X-TraceForge-Dry-Run',
              in: 'header',
              required: false,
              schema: { type: 'boolean' },
              description: 'Set to true to validate and preview planned requests without mutating upstream state.',
            },
            {
              name: 'X-TraceForge-Subject',
              in: 'header',
              required: false,
              schema: { type: 'string' },
              description: 'End-user subject ID when using per-user identity isolation.',
            },
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: meta.inputJsonSchema,
              },
            },
          },
          responses: {
            '200': {
              description: 'Tool invocation succeeded',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      ok: { type: 'boolean' },
                      status: { type: 'string' },
                      data: meta.outputJsonSchema,
                      truncated: { type: 'boolean' },
                      durationMs: { type: 'number' },
                    },
                  },
                },
              },
            },
            '202': {
              description: 'Execution paused awaiting human approval (write/destructive policy)',
            },
            '403': {
              description: 'Policy denied or identity scope violation',
            },
          },
        },
      };
    }
  }

  return {
    openapi: '3.1.0',
    info: {
      title: options?.title ?? 'TraceForge Unified Agent API Gateway',
      version: options?.version ?? '0.1.0',
      description:
        'Auto-generated OpenAPI 3.1 contract from canonical TraceForge Connectors with policy, risk annotations, and response budget shaping.',
    },
    servers: [{ url: options?.serverUrl ?? 'http://127.0.0.1:4780' }],
    paths,
  };
}
