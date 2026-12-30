import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startMockCorpPortal, type MockPortalHandle } from '../../examples/mock-corp-portal/dist/index.js';
import { analyzeTraceBundle } from '../../packages/analyzer/dist/index.js';
import { captureWithPlaywright, writeRawCapture } from '../../packages/capture/dist/index.js';
import { createConnectorClient } from '../../packages/exporters/dist/index.js';
import {
  ConnectorRegistry,
  startGatewayServer,
  type RunningGatewayHandle,
} from '../../packages/gateway/dist/index.js';
import {
  detectConnectorDrift,
  PipelineStateMachine,
  scaffoldConnector,
} from '../../packages/pipeline/dist/index.js';
import { redactCapture } from '../../packages/redactor/dist/index.js';
import {
  createLocalStorageRuntime,
  type LocalStorageRuntime,
} from '../../packages/storage/dist/index.js';
import { verifyConnector } from '../../packages/verifier/dist/index.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');

describe('TraceForge End-to-End Full Lifecycle vs NovaDesk Enterprise Portal', () => {
  let portal: MockPortalHandle;
  let workspaceDir: string;
  let storage: LocalStorageRuntime;
  let gateway: RunningGatewayHandle | null = null;

  beforeAll(async () => {
    portal = await startMockCorpPortal();
    workspaceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'traceforge-e2e-'));
    storage = createLocalStorageRuntime({
      dataDir: path.join(workspaceDir, '.traceforge', 'data'),
      vaultDir: path.join(workspaceDir, '.traceforge', 'vault'),
    });
  });

  afterAll(async () => {
    if (gateway) await gateway.close();
    storage.close();
    await portal.close();
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  });

  it('executes Playwright capture -> redact -> analyze -> scaffold -> L0/L1/L2/L3 verify -> Gateway MCP/REST/SDK/Approval/Audit', async () => {
    const pipeline = new PipelineStateMachine(storage.store);
    await pipeline.init('novadesk', portal.baseUrl);

    // -------------------------------------------------------------------------
    // 1. REAL Playwright + Chrome browser sniffing against NovaDesk SPA
    // -------------------------------------------------------------------------
    const rawCapture = await captureWithPlaywright({
      appId: 'novadesk',
      url: portal.baseUrl,
      headless: true,
      async onPageReady(page, setAction) {
        setAction('login_novadesk');
        await page.click('#login-btn');
        await page.waitForSelector('.ticket-item');

        setAction('inspect_ticket_detail');
        await page.click('.ticket-item[data-id="TKT-1001"]');
        await page.waitForSelector('#ticket-detail:not(:empty)');

        setAction('create_ticket_signed');
        await page.fill('#new-title', 'E2E Sniffed Ticket');
        await page.fill('#new-desc', 'Created during automated Playwright capture');
        await page.click('#create-btn');
        await page.waitForFunction(
          () => Boolean((window as unknown as { __lastCreatedTicketId?: string }).__lastCreatedTicketId),
        );

        const createdId = await page.evaluate(
          () => (window as unknown as { __lastCreatedTicketId: string }).__lastCreatedTicketId,
        );

        setAction('update_and_delete_ticket');
        await page.evaluate(async (id: string) => {
          const w = window as unknown as {
            __updateTicket: (i: string, s: string) => Promise<unknown>;
            __deleteTicket: (i: string) => Promise<unknown>;
          };
          await w.__updateTicket(id, 'in_progress');
          await w.__deleteTicket(id);
        }, createdId);
      },
    });

    const rawPath = writeRawCapture(rawCapture, path.join(workspaceDir, '.traceforge', 'raw'));
    expect(fs.existsSync(rawPath)).toBe(true);
    expect(rawCapture.exchanges.length).toBeGreaterThanOrEqual(8);
    await pipeline.transition('novadesk', 'CAPTURED', 'Playwright capture complete', {
      rawCapturePath: rawPath,
    });

    // -------------------------------------------------------------------------
    // 2. Mandatory Redact-First Scrubbing & Auth Topology Extraction
    // -------------------------------------------------------------------------
    const sanitized = redactCapture(rawCapture);
    const sanitizedJson = JSON.stringify(sanitized);
    // ZERO leaked secrets or PII
    expect(sanitizedJson).not.toContain('NovaPass2026!');
    expect(sanitizedJson).not.toContain('13800138000');
    expect(sanitizedJson).not.toContain('alice@novadesk.corp');
    expect(sanitized.redactionSummary.totalReplacements).toBeGreaterThan(5);

    // Accurate Auth Flow Topology extraction
    expect(sanitized.authTopology.detectedStrategies).toContain('bearer-jwt');
    expect(sanitized.authTopology.detectedStrategies).toContain('cookie-csrf');
    expect(sanitized.authTopology.detectedStrategies).toContain('custom-signer');
    expect(sanitized.authTopology.loginEndpoints).toContain('POST /api/auth/login');
    expect(sanitized.authTopology.csrfBindings.some((b) => b.sourceCookie === 'nd_csrf')).toBe(true);
    expect(
      sanitized.authTopology.suspectedDynamicSigners.some(
        (s) => s.signatureHeader.toLowerCase() === 'x-corp-signature',
      ),
    ).toBe(true);

    await pipeline.transition('novadesk', 'REDACTED', 'Redacted trace bundle');

    // -------------------------------------------------------------------------
    // 3. Deterministic Analysis & Blueprint Drafting
    // -------------------------------------------------------------------------
    const analysis = await analyzeTraceBundle(sanitized, { llmMode: 'off' });
    expect(analysis.noiseFilterSummary.droppedExchanges).toBeGreaterThanOrEqual(3); // HTML, CSS, telemetry, heartbeat
    const paths = analysis.endpoints.map((e) => `${e.method} ${e.pathTemplate}`);
    expect(paths).toContain('GET /api/tickets');
    expect(paths).toContain('GET /api/tickets/:ticketId');
    expect(paths).toContain('GET /api/tickets/:ticketId/comments');
    expect(paths).toContain('POST /api/tickets');
    expect(paths).toContain('PATCH /api/tickets/:ticketId');
    expect(paths).toContain('DELETE /api/tickets/:ticketId');

    const listToolDraft = analysis.recommendedTools.find((t) => t.name === 'list_tickets');
    expect(listToolDraft?.suggestedOmitFields).toContain('_uiMeta');
    expect(listToolDraft?.suggestedOmitFields).toContain('internalDebug');

    const deleteToolDraft = analysis.recommendedTools.find((t) => t.riskLevel === 'destructive');
    expect(deleteToolDraft).toBeDefined();

    await pipeline.transition('novadesk', 'ANALYZED', 'Analysis complete');

    // -------------------------------------------------------------------------
    // 4. Scaffold Real Connector Package & Compile It
    // -------------------------------------------------------------------------
    // Scaffold into repo connectors/ dir temporarily (or symlink node_modules into workspaceDir)
    const connectorsDir = path.join(workspaceDir, 'connectors');
    fs.mkdirSync(connectorsDir, { recursive: true });
    // Symlink node_modules and tsconfig.base.json so tsc compiles the generated connector identically to repo
    fs.symlinkSync(
      path.join(REPO_ROOT, 'node_modules'),
      path.join(workspaceDir, 'node_modules'),
      'dir',
    );
    fs.copyFileSync(
      path.join(REPO_ROOT, 'tsconfig.base.json'),
      path.join(workspaceDir, 'tsconfig.base.json'),
    );

    const scaffolded = scaffoldConnector({
      report: analysis,
      sanitizedBundle: sanitized,
      connectorsRootDir: connectorsDir,
      displayName: 'NovaDesk Portal',
      appKind: 'web',
    });

    // Symlink @traceforge workspace deps + zod inside connector's local node_modules before tsc & ESM load
    const connNmRoot = path.join(scaffolded.connectorDir, 'node_modules');
    const connNodeModules = path.join(connNmRoot, '@traceforge');
    fs.mkdirSync(connNodeModules, { recursive: true });
    for (const pkg of ['core', 'storage', 'auth-runtime', 'connector-sdk']) {
      fs.symlinkSync(
        path.join(REPO_ROOT, 'packages', pkg),
        path.join(connNodeModules, pkg),
        'dir',
      );
    }
    fs.symlinkSync(
      path.join(REPO_ROOT, 'packages', 'core', 'node_modules', 'zod'),
      path.join(connNmRoot, 'zod'),
      'dir',
    );

    // Compile the generated connector using the repo's TypeScript compiler!
    const genTsconfigPath = path.join(scaffolded.connectorDir, 'tsconfig.json');
    const tscBin = path.join(REPO_ROOT, 'node_modules', '.bin', 'tsc');
    try {
      execFileSync(tscBin, ['-p', genTsconfigPath], { encoding: 'utf8' });
    } catch (err) {
      const execErr = err as { stdout?: string; stderr?: string };
      throw new Error(`tsc failed on scaffolded connector:\n${execErr.stdout ?? ''}\n${execErr.stderr ?? ''}`);
    }

    const registry = new ConnectorRegistry({ connectorsDir });
    const connector = await registry.loadConnectorFromDir(scaffolded.connectorDir);
    expect(connector.manifest.id).toBe('novadesk');
    expect(connector.manifest.auth.requiresCustomSigner).toBe(true);
    expect(connector.customSigner).toBeDefined();

    // Also test Drift Detector (zero breaking drift against its own analysis)
    const drift = detectConnectorDrift(connector, analysis);
    expect(drift.hasBreakingDrift).toBe(false);

    await pipeline.transition('novadesk', 'SCAFFOLDED', 'Connector scaffolded & compiled', {
      connectorDir: scaffolded.connectorDir,
    });

    // -------------------------------------------------------------------------
    // 5. Configure Real Encrypted Vault Credentials & Run L0 -> L1 -> L2 -> L3
    // -------------------------------------------------------------------------
    await storage.vault.putCredential(
      { connectorId: 'novadesk', scope: 'operator', subjectId: 'default' },
      {
        strategy: 'bearer-jwt',
        secrets: {
          username: portal.credentials.username,
          password: portal.credentials.password,
          hmacSecret: portal.hmacSecret,
        },
      },
    );

    const sampleInputs: Record<string, Record<string, unknown>> = {
      list_tickets: { limit: 10 },
      get_tickets_by_ticket_id: { ticketId: 'TKT-1001' },
      get_tickets_by_ticket_id_comments: { ticketId: 'TKT-1001' },
      get_employees_me: {},
      create_tickets: { title: 'Dry-run title', description: 'Safe dry-run test', priority: 'low' },
      update_tickets_by_ticket_id: { ticketId: 'TKT-1001', status: 'in_progress' },
      delete_tickets_by_ticket_id: { ticketId: 'TKT-1002' },
    };

    const verifyReport = await verifyConnector(connector, {
      tiers: ['L0', 'L1', 'L2', 'L3'],
      connectorDir: scaffolded.connectorDir,
      sanitizedBundle: sanitized,
      vault: storage.vault,
      sampleInputs,
      l3DryRunOnly: true,
    });

    expect(
      verifyReport.passed,
      `Verification failed: ${JSON.stringify(verifyReport.checks.filter((c) => !c.passed), null, 2)}`,
    ).toBe(true);
    // Confirm L1 fault-injection checks & L2 write hard-blocks ran!
    expect(verifyReport.checks.some((c) => c.id === 'l1.fault.401_refresh' && c.passed)).toBe(true);
    expect(verifyReport.checks.some((c) => c.id === 'l1.fault.secret_leak_guard' && c.passed)).toBe(true);
    expect(verifyReport.checks.some((c) => c.id.startsWith('l2.blocked.') && c.skipped)).toBe(true);
    // Confirm NovaDesk still has its original 2 tickets untouched after L2 + L3 dry-run!
    expect(portal.getTickets()).toHaveLength(2);

    // -------------------------------------------------------------------------
    // 6. Start Unified Gateway -> Test MCP HTTP, OpenAPI/REST, SDK, Approval & Audit
    // -------------------------------------------------------------------------
    gateway = await startGatewayServer({
      registry,
      store: storage.store,
      vault: storage.vault,
      port: 0,
    });

    // 6a. MCP Streamable HTTP via Official MCP Client SDK!
    const mcpClient = new Client({ name: 'e2e-agent', version: '1.0.0' });
    const mcpTransport = new StreamableHTTPClientTransport(new URL(`${gateway.url}/mcp/novadesk`));
    await mcpClient.connect(mcpTransport);
    const listed = await mcpClient.listTools();
    expect(listed.tools.some((t) => t.name === 'list_tickets')).toBe(true);
    const deleteMeta = listed.tools.find((t) => t.name === 'delete_tickets_by_ticket_id');
    expect(deleteMeta?.annotations?.destructiveHint).toBe(true);

    const mcpCallRes = await mcpClient.callTool({
      name: 'list_tickets',
      arguments: { limit: 10 },
    });
    const mcpContent = (mcpCallRes.content as Array<{ type: string; text: string }>)[0]!.text;
    const mcpOutcome = JSON.parse(mcpContent) as {
      ok: boolean;
      data: { items: Array<Record<string, unknown>> };
    };
    expect(mcpOutcome.ok).toBe(true);
    expect(mcpOutcome.data.items).toHaveLength(2);
    // Verify Context-Budget Response Shaper stripped bloated UI/debug fields!
    expect(mcpOutcome.data.items[0]!._uiMeta).toBeUndefined();
    expect(mcpOutcome.data.items[0]!.internalDebug).toBeUndefined();
    await mcpClient.close();

    // 6b. OpenAPI 3.1 Spec & REST API
    const openApiRes = await fetch(`${gateway.url}/openapi.json`);
    const openApi = (await openApiRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(openApi.openapi).toBe('3.1.0');
    expect(openApi.paths['/api/v1/apps/novadesk/tools/list_tickets']).toBeDefined();

    // 6c. Live signed WRITE via Typed SDK Client (proves Cookie + CSRF + Bearer JWT + HMAC Signer all work!)
    const sdkClient = createConnectorClient(connector, (req) => gateway!.executor.invoke(req));
    const createRes = await sdkClient.create_tickets!({
      title: 'Forged via TraceForge SDK',
      description: 'Authenticated with JWT + Cookie + CSRF + HMAC',
      priority: 'high',
    });
    expect(createRes.ok, `Create failed: ${JSON.stringify(createRes)}`).toBe(true);
    const createdTicketId = (createRes.data as { id: string }).id;
    expect(portal.getTickets()).toHaveLength(3);

    // 6d. DESTRUCTIVE tool over REST -> MUST trigger Approval Ticket (HTTP 202), NOT delete yet!
    const deleteRes = await fetch(
      `${gateway.url}/api/v1/apps/novadesk/tools/delete_tickets_by_ticket_id`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-traceforge-caller': 'ops-agent',
        },
        body: JSON.stringify({ ticketId: createdTicketId }),
      },
    );
    expect(deleteRes.status).toBe(202);
    const deletePayload = (await deleteRes.json()) as {
      ok: boolean;
      status: string;
      approvalTicketId: string;
    };
    expect(deletePayload.status).toBe('pending_approval');
    expect(deletePayload.approvalTicketId).toBeTruthy();
    // Ticket MUST still exist before human approval!
    expect(portal.getTickets()).toHaveLength(3);

    // 6e. Approve via Admin Console API -> executes frozen signed DELETE!
    const approveRes = await fetch(
      `${gateway.url}/admin/api/approvals/${deletePayload.approvalTicketId}/approve`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ decidedBy: 'secops-lead', note: 'Verified safe cleanup' }),
      },
    );
    const approveData = (await approveRes.json()) as {
      ok: boolean;
      ticket: { status: string };
      outcome: { ok: boolean; data: { deleted: boolean; id: string } };
    };
    expect(approveData.ok).toBe(true);
    expect(approveData.ticket.status).toBe('executed');
    expect(approveData.outcome.data).toEqual({ deleted: true, id: createdTicketId });
    // Ticket is NOW deleted!
    expect(portal.getTickets()).toHaveLength(2);

    // 6f. Verify Audit Logs persisted cleanly in SQLite
    const auditRes = await fetch(`${gateway.url}/admin/api/audit?connectorId=novadesk`);
    const auditData = (await auditRes.json()) as { ok: boolean; logs: Array<{ status: string; surface: string }> };
    expect(auditData.ok).toBe(true);
    expect(auditData.logs.some((l) => l.surface === 'mcp-http' && l.status === 'success')).toBe(true);
    expect(auditData.logs.some((l) => l.status === 'pending_approval')).toBe(true);
    expect(auditData.logs.some((l) => l.surface === 'approval' && l.status === 'success')).toBe(true);

    // 6g. Verify Machine-First CLI `doctor --json`
    const cliOut = execFileSync(
      'node',
      [path.join(REPO_ROOT, 'packages/cli/dist/bin.js'), '--json', 'doctor'],
      { cwd: REPO_ROOT, encoding: 'utf8' },
    );
    const cliEnvelope = JSON.parse(cliOut) as { ok: boolean; command: string; data: { nodeVersion: string } };
    expect(cliEnvelope.ok).toBe(true);
    expect(cliEnvelope.command).toBe('doctor');
    expect(cliEnvelope.data.nodeVersion).toMatch(/^v22\./);
  });
});
