import fs from 'node:fs';
import path from 'node:path';
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import {
  type AuthStrategyType,
  type IdentityScope,
  IdentityScopeSchema,
  type ToolPolicyRule,
  ToolPolicyRuleSchema,
} from '@traceforge/core';
import {
  generateOpenApiSpec,
  generateTypeScriptSdkSource,
  handleMcpStreamableHttpRequest,
} from '@traceforge/exporters';
import type { SecretVaultAdapter, StateStoreAdapter } from '@traceforge/storage';
import { GatewayExecutor } from './executor.js';
import { PolicyEngine } from './policy-engine.js';
import type { ConnectorRegistry } from './registry.js';

export interface CreateGatewayAppOptions {
  registry: ConnectorRegistry;
  store: StateStoreAdapter;
  vault: SecretVaultAdapter;
  consoleDistDir?: string;
  publicBaseUrl?: string;
  adminToken?: string;
  approvalWebhookUrl?: string;
}

const MIME_MAP: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

export function createGatewayApp(options: CreateGatewayAppOptions): {
  app: Hono;
  executor: GatewayExecutor;
} {
  const policyEngine = new PolicyEngine();
  const executor = new GatewayExecutor({
    registry: options.registry,
    store: options.store,
    vault: options.vault,
    policyEngine,
    publicBaseUrl: options.publicBaseUrl,
    approvalWebhookUrl: options.approvalWebhookUrl,
  });

  // Load persisted policy rules asynchronously on startup if present
  void options.store.getPolicyRules().then((saved) => {
    if (saved.length > 0) policyEngine.setRules(saved);
  });

  const app = new Hono();
  app.use('*', cors());

  const adminToken = options.adminToken ?? process.env.TRACEFORGE_ADMIN_TOKEN;
  const checkAdminAuth = (authHeader?: string): boolean => {
    if (!adminToken) return true;
    return authHeader === `Bearer ${adminToken}`;
  };

  // Health probe
  app.get('/healthz', (c) =>
    c.json({
      ok: true,
      service: 'traceforge-gateway',
      connectorsLoaded: options.registry.list().length,
      timestamp: new Date().toISOString(),
    }),
  );

  // =========================================================================
  // Surface 1: MCP Streamable HTTP (Aggregated & Per-Connector)
  // =========================================================================
  app.all('/mcp', async (c) => {
    const callerId = c.req.header('x-traceforge-caller') ?? 'mcp-http-client';
    const subjectId = c.req.header('x-traceforge-subject') ?? undefined;
    const rawScope = c.req.header('x-traceforge-scope');
    const parsedScope = rawScope ? IdentityScopeSchema.safeParse(rawScope) : null;

    return handleMcpStreamableHttpRequest(c.req.raw, {
      connectors: options.registry.list(),
      invokeTool: (req) => executor.invoke(req),
      namespaceTools: true,
      defaultCallerId: callerId,
      defaultIdentityScope: parsedScope?.success ? parsedScope.data : undefined,
      defaultSubjectId: subjectId,
      serverName: 'traceforge-hub',
    });
  });

  app.all('/mcp/:connectorId', async (c) => {
    const connectorId = c.req.param('connectorId');
    const connector = options.registry.get(connectorId);
    if (!connector) {
      return c.json({ ok: false, error: `Connector "${connectorId}" not found` }, 404);
    }
    const callerId = c.req.header('x-traceforge-caller') ?? 'mcp-http-client';
    const subjectId = c.req.header('x-traceforge-subject') ?? undefined;
    return handleMcpStreamableHttpRequest(c.req.raw, {
      connectors: [connector],
      invokeTool: (req) => executor.invoke(req),
      namespaceTools: false,
      defaultCallerId: callerId,
      defaultSubjectId: subjectId,
      serverName: `traceforge-${connectorId}`,
    });
  });

  // =========================================================================
  // Surface 2: OpenAPI 3.1 + REST Tool Invocation + SDK Export
  // =========================================================================
  app.get('/openapi.json', (c) => {
    const spec = generateOpenApiSpec(options.registry.list(), {
      serverUrl: options.publicBaseUrl ?? new URL(c.req.url).origin,
    });
    return c.json(spec);
  });

  app.get('/api/v1/apps', (c) => {
    return c.json({
      ok: true,
      apps: options.registry.list().map((conn) => conn.describe()),
    });
  });

  app.get('/api/v1/apps/:connectorId/openapi.json', (c) => {
    const connector = options.registry.get(c.req.param('connectorId'));
    if (!connector) return c.json({ ok: false, error: 'Connector not found' }, 404);
    return c.json(
      generateOpenApiSpec([connector], {
        title: `${connector.manifest.name} (TraceForge)`,
        version: connector.manifest.version,
        serverUrl: options.publicBaseUrl ?? new URL(c.req.url).origin,
      }),
    );
  });

  app.get('/api/v1/apps/:connectorId/sdk.ts', (c) => {
    const connector = options.registry.get(c.req.param('connectorId'));
    if (!connector) return c.text('Connector not found', 404);
    const code = generateTypeScriptSdkSource(
      connector,
      options.publicBaseUrl ?? new URL(c.req.url).origin,
    );
    return c.text(code, 200, { 'content-type': 'text/plain; charset=utf-8' });
  });

  app.get('/api/v1/apps/:connectorId/tools', (c) => {
    const connector = options.registry.get(c.req.param('connectorId'));
    if (!connector) return c.json({ ok: false, error: 'Connector not found' }, 404);
    return c.json({ ok: true, descriptor: connector.describe() });
  });

  app.post('/api/v1/apps/:connectorId/tools/:toolName', async (c) => {
    const connectorId = c.req.param('connectorId');
    const toolName = c.req.param('toolName');
    const body = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const dryRun = c.req.header('x-traceforge-dry-run') === 'true';
    const callerId = c.req.header('x-traceforge-caller') ?? 'rest-client';
    const subjectId = c.req.header('x-traceforge-subject') ?? undefined;
    const rawScope = c.req.header('x-traceforge-scope');
    const parsedScope = rawScope ? IdentityScopeSchema.safeParse(rawScope) : null;
    const approvalTicketId = c.req.header('x-traceforge-approval-ticket') ?? undefined;

    const outcome = await executor.invoke({
      connectorId,
      toolName,
      input: body,
      surface: 'rest',
      callerId,
      identityScope: parsedScope?.success ? parsedScope.data : undefined,
      subjectId,
      dryRun,
      approvalTicketId,
    });

    const httpStatus =
      outcome.status === 'pending_approval'
        ? 202
        : outcome.status === 'denied'
          ? 403
          : outcome.ok
            ? 200
            : outcome.error?.code === 'NOT_FOUND'
              ? 404
              : outcome.error?.code === 'VALIDATION_ERROR'
                ? 400
                : 500;
    return c.json(outcome, httpStatus);
  });

  // =========================================================================
  // Control Plane / Admin Console API (`/admin/api/*`)
  // =========================================================================
  app.use('/admin/api/*', async (c, next) => {
    if (!checkAdminAuth(c.req.header('authorization'))) {
      return c.json({ ok: false, error: 'Unauthorized admin request' }, 401);
    }
    await next();
  });

  app.get('/admin/api/overview', async (c) => {
    const connectors = options.registry.list();
    const creds = await options.vault.listMetadata();
    const pendingApprovals = await options.store.listApprovalTickets({ status: 'pending' });
    const recentAudits = await options.store.listAuditLogs({ limit: 50 });
    const pipelines = await options.store.listPipelines();

    const totalTools = connectors.reduce((sum, conn) => sum + conn.tools.length, 0);
    const riskBreakdown = { read: 0, write: 0, destructive: 0 };
    for (const conn of connectors) {
      for (const t of conn.tools) riskBreakdown[t.riskLevel] += 1;
    }

    return c.json({
      ok: true,
      stats: {
        connectorsCount: connectors.length,
        totalTools,
        riskBreakdown,
        configuredCredentials: creds.length,
        pendingApprovals: pendingApprovals.length,
        recentInvocations: recentAudits.length,
        activePipelines: pipelines.length,
      },
      gatewayUrl: options.publicBaseUrl ?? new URL(c.req.url).origin,
    });
  });

  app.get('/admin/api/connectors', async (c) => {
    const creds = await options.vault.listMetadata();
    const items = options.registry.listEntries().map((entry) => {
      const desc = entry.connector.describe();
      const matchingCreds = creds.filter((cr) => cr.connectorId === desc.manifest.id);
      return {
        ...desc,
        loadedAt: entry.loadedAt,
        sourcePath: entry.sourcePath,
        credentials: matchingCreds,
      };
    });
    return c.json({ ok: true, connectors: items });
  });

  app.post('/admin/api/connectors/reload', async (c) => {
    const report = await options.registry.reloadFromDisk();
    return c.json({ ok: true, report });
  });

  app.get('/admin/api/vault', async (c) => {
    const connectorId = c.req.query('connectorId');
    const credentials = await options.vault.listMetadata(connectorId);
    return c.json({ ok: true, credentials });
  });

  app.post('/admin/api/vault', async (c) => {
    const body = (await c.req.json()) as {
      connectorId: string;
      scope?: IdentityScope;
      subjectId?: string;
      strategy: AuthStrategyType;
      secrets: Record<string, string>;
      metadata?: Record<string, unknown>;
      expiresAt?: string;
    };
    const meta = await options.vault.putCredential(
      {
        connectorId: body.connectorId,
        scope: body.scope ?? 'operator',
        subjectId: body.subjectId ?? 'default',
      },
      {
        strategy: body.strategy,
        secrets: body.secrets,
        metadata: body.metadata,
        expiresAt: body.expiresAt,
      },
    );
    return c.json({ ok: true, credential: meta });
  });

  app.delete('/admin/api/vault/:connectorId/:scope/:subjectId', async (c) => {
    const deleted = await options.vault.deleteCredential({
      connectorId: c.req.param('connectorId'),
      scope: c.req.param('scope') as IdentityScope,
      subjectId: c.req.param('subjectId'),
    });
    return c.json({ ok: true, deleted });
  });

  app.post('/admin/api/vault/:connectorId/health', async (c) => {
    const connectorId = c.req.param('connectorId');
    const body = (await c.req.json().catch(() => ({}))) as {
      scope?: IdentityScope;
      subjectId?: string;
    };
    try {
      const result = await executor.checkConnectorAuthHealth(
        connectorId,
        body.scope,
        body.subjectId,
      );
      return c.json({ ok: true, health: result });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.post('/admin/api/playground/invoke', async (c) => {
    const body = (await c.req.json()) as {
      connectorId: string;
      toolName: string;
      input?: Record<string, unknown>;
      dryRun?: boolean;
      identityScope?: IdentityScope;
      subjectId?: string;
    };
    const outcome = await executor.invoke({
      connectorId: body.connectorId,
      toolName: body.toolName,
      input: body.input ?? {},
      surface: 'playground',
      callerId: 'web-console-operator',
      identityScope: body.identityScope,
      subjectId: body.subjectId,
      dryRun: body.dryRun,
    });
    return c.json(outcome);
  });

  app.get('/admin/api/approvals', async (c) => {
    const status = c.req.query('status') as ApprovalTicketFilterStatus | undefined;
    const tickets = await options.store.listApprovalTickets({
      ...(status ? { status } : {}),
      limit: 100,
    });
    // Never return rawArgsEncrypted to frontend UI
    const sanitized = tickets.map(({ rawArgsEncrypted: _hidden, ...rest }) => rest);
    return c.json({ ok: true, tickets: sanitized });
  });

  app.post('/admin/api/approvals/:ticketId/approve', async (c) => {
    const ticketId = c.req.param('ticketId');
    const body = (await c.req.json().catch(() => ({}))) as {
      decidedBy?: string;
      note?: string;
    };
    try {
      const result = await executor.approveAndExecuteTicket(
        ticketId,
        body.decidedBy ?? 'console-admin',
        body.note,
      );
      const { rawArgsEncrypted: _hidden, ...safeTicket } = result.ticket;
      return c.json({ ok: true, ticket: safeTicket, outcome: result.outcome });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.post('/admin/api/approvals/:ticketId/reject', async (c) => {
    const ticketId = c.req.param('ticketId');
    const body = (await c.req.json().catch(() => ({}))) as {
      decidedBy?: string;
      note?: string;
    };
    try {
      const ticket = await executor.rejectTicket(
        ticketId,
        body.decidedBy ?? 'console-admin',
        body.note,
      );
      const { rawArgsEncrypted: _hidden, ...safeTicket } = ticket;
      return c.json({ ok: true, ticket: safeTicket });
    } catch (err) {
      return c.json({ ok: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
  });

  app.get('/admin/api/audit', async (c) => {
    const logs = await options.store.listAuditLogs({
      connectorId: c.req.query('connectorId') || undefined,
      riskLevel: (c.req.query('riskLevel') as 'read' | 'write' | 'destructive' | undefined) || undefined,
      limit: Number(c.req.query('limit') ?? 100),
    });
    return c.json({ ok: true, logs });
  });

  app.get('/admin/api/pipelines', async (c) => {
    const pipelines = await options.store.listPipelines();
    return c.json({ ok: true, pipelines });
  });

  app.get('/admin/api/policies', (c) => {
    return c.json({ ok: true, rules: policyEngine.getRules() });
  });

  app.put('/admin/api/policies', async (c) => {
    const body = (await c.req.json()) as { rules: ToolPolicyRule[] };
    const validated = body.rules.map((r) => ToolPolicyRuleSchema.parse(r));
    policyEngine.setRules(validated);
    await options.store.savePolicyRules(validated);
    return c.json({ ok: true, rules: validated });
  });

  // =========================================================================
  // Built-in Web Admin Console Static Hosting
  // =========================================================================
  const consoleDir = options.consoleDistDir;
  if (consoleDir && fs.existsSync(consoleDir)) {
    app.get('*', (c) => {
      const reqPath = c.req.path === '/' ? '/index.html' : c.req.path;
      const safeRel = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, '');
      let filePath = path.join(consoleDir, safeRel);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(consoleDir, 'index.html');
      }
      if (!fs.existsSync(filePath)) {
        return c.text('Console UI not built yet. Run `pnpm build:console`.', 404);
      }
      const ext = path.extname(filePath).toLowerCase();
      const buf = fs.readFileSync(filePath);
      return new Response(buf, {
        status: 200,
        headers: { 'content-type': MIME_MAP[ext] ?? 'application/octet-stream' },
      });
    });
  } else {
    app.get('/', (c) =>
      c.json({
        service: 'TraceForge Gateway',
        endpoints: {
          mcpHub: '/mcp',
          openApi: '/openapi.json',
          apps: '/api/v1/apps',
          adminApi: '/admin/api/overview',
        },
        note: 'Build @traceforge/console to enable the embedded Web Admin Console UI.',
      }),
    );
  }

  return { app, executor };
}

type ApprovalTicketFilterStatus =
  | 'pending'
  | 'approved'
  | 'rejected'
  | 'executed'
  | 'failed'
  | 'expired';

export interface RunningGatewayHandle {
  url: string;
  port: number;
  executor: GatewayExecutor;
  close(): Promise<void>;
}

export async function startGatewayServer(
  options: CreateGatewayAppOptions & { host?: string; port?: number },
): Promise<RunningGatewayHandle> {
  const host = options.host ?? process.env.TRACEFORGE_HOST ?? '127.0.0.1';
  const requestedPort = options.port ?? Number(process.env.TRACEFORGE_PORT ?? 4780);

  let resolvedUrl = options.publicBaseUrl ?? `http://${host}:${requestedPort}`;
  const { app, executor } = createGatewayApp({
    ...options,
    publicBaseUrl: resolvedUrl,
  });

  const server = serve({
    fetch: app.fetch,
    hostname: host,
    port: requestedPort,
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.once('listening', () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : requestedPort;
  resolvedUrl = `http://${host}:${actualPort}`;

  return {
    url: resolvedUrl,
    port: actualPort,
    executor,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
