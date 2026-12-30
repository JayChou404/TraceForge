import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool as McpToolSpec,
} from '@modelcontextprotocol/sdk/types.js';
import type { ConnectorDefinition } from '@traceforge/connector-sdk';
import { getToolMetadata } from '@traceforge/connector-sdk';
import type { IdentityScope } from '@traceforge/core';
import type { ToolInvokeFn } from './types.js';

export interface CreateMcpServerOptions {
  connectors: ConnectorDefinition[];
  invokeTool: ToolInvokeFn;
  /** When true (multi-app hub), tools are namespaced as `<connectorId>__<toolName>` */
  namespaceTools?: boolean;
  surface?: 'mcp-http' | 'mcp-stdio';
  defaultCallerId?: string;
  defaultIdentityScope?: IdentityScope;
  defaultSubjectId?: string;
  serverName?: string;
  serverVersion?: string;
}

/**
 * Compiles one or more canonical ConnectorDefinitions into an official MCP Server,
 * automatically mapping TraceForge risk levels to MCP tool annotations
 * (`readOnlyHint`, `destructiveHint`, `idempotentHint`).
 */
export function createMcpServerForConnectors(options: CreateMcpServerOptions): Server {
  const namespaceTools = options.namespaceTools ?? options.connectors.length > 1;
  const surface = options.surface ?? 'mcp-http';

  const toolMap = new Map<
    string,
    { connectorId: string; toolName: string; spec: McpToolSpec }
  >();

  for (const connector of options.connectors) {
    for (const tool of connector.tools) {
      const meta = getToolMetadata(tool);
      const exposedName = namespaceTools
        ? `${connector.manifest.id}__${tool.name}`
        : tool.name;

      const inputSchema = meta.inputJsonSchema as Record<string, unknown>;
      const mcpTool: McpToolSpec = {
        name: exposedName,
        description: `[${connector.manifest.name} | risk:${meta.riskLevel}] ${meta.description}`,
        inputSchema: {
          type: 'object',
          ...(inputSchema.properties ? { properties: inputSchema.properties as Record<string, object> } : { properties: {} }),
          ...(Array.isArray(inputSchema.required) ? { required: inputSchema.required as string[] } : {}),
        },
        annotations: {
          title: `${connector.manifest.name}: ${tool.name}`,
          readOnlyHint: meta.riskLevel === 'read',
          destructiveHint: meta.riskLevel === 'destructive',
          idempotentHint: meta.idempotent,
          openWorldHint: true,
        },
      };

      toolMap.set(exposedName, {
        connectorId: connector.manifest.id,
        toolName: tool.name,
        spec: mcpTool,
      });
    }
  }

  const server = new Server(
    {
      name: options.serverName ?? 'traceforge-mcp',
      version: options.serverVersion ?? '0.1.0',
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return {
      tools: [...toolMap.values()].map((entry) => entry.spec),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const entry = toolMap.get(request.params.name);
    if (!entry) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              ok: false,
              error: {
                code: 'NOT_FOUND',
                message: `Unknown MCP tool "${request.params.name}"`,
                availableTools: [...toolMap.keys()],
              },
            }),
          },
        ],
      };
    }

    const rawArgs = (request.params.arguments ?? {}) as Record<string, unknown>;
    const dryRun = typeof rawArgs._dryRun === 'boolean' ? rawArgs._dryRun : undefined;
    const approvalTicketId =
      typeof rawArgs._approvalTicketId === 'string' ? rawArgs._approvalTicketId : undefined;
    const subjectId =
      typeof rawArgs._subjectId === 'string' ? rawArgs._subjectId : options.defaultSubjectId;

    const cleanArgs = { ...rawArgs };
    delete cleanArgs._dryRun;
    delete cleanArgs._approvalTicketId;
    delete cleanArgs._subjectId;

    const outcome = await options.invokeTool({
      connectorId: entry.connectorId,
      toolName: entry.toolName,
      input: cleanArgs,
      surface,
      callerId: options.defaultCallerId ?? 'mcp-client',
      identityScope: options.defaultIdentityScope,
      subjectId,
      dryRun,
      approvalTicketId,
    });

    return {
      isError: !outcome.ok && outcome.status !== 'pending_approval',
      content: [
        {
          type: 'text',
          text: JSON.stringify(outcome, null, 2),
        },
      ],
    };
  });

  return server;
}

/**
 * Serves one or more Connectors over MCP stdio transport (for local Coding Agents / Claude Desktop / Cursor).
 */
export async function startMcpStdioServer(
  options: Omit<CreateMcpServerOptions, 'surface'>,
): Promise<Server> {
  const server = createMcpServerForConnectors({
    ...options,
    surface: 'mcp-stdio',
  });
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}

/**
 * Handles a stateless Streamable HTTP MCP Web Standard Request (ideal for Hono/Node Gateway).
 */
export async function handleMcpStreamableHttpRequest(
  request: Request,
  options: Omit<CreateMcpServerOptions, 'surface'>,
): Promise<Response> {
  const server = createMcpServerForConnectors({
    ...options,
    surface: 'mcp-http',
  });
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);
  try {
    return await transport.handleRequest(request);
  } finally {
    await server.close().catch(() => {});
  }
}
