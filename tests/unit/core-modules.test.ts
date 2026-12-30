import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeTraceBundle, type LlmProvider } from '../../packages/analyzer/dist/index.js';
import { resolveScopedCredential } from '../../packages/auth-runtime/dist/index.js';
import {
  ingestCurlCommands,
  ingestHarContent,
  ingestOpenApiContent,
  startDesktopProxyCapture,
} from '../../packages/capture/dist/index.js';
import {
  getDesktopDriver,
  registerDesktopDriver,
  shapeResponseForAgent,
} from '../../packages/connector-sdk/dist/index.js';
import { ErrorCodes, TraceForgeError } from '../../packages/core/dist/index.js';
import { PolicyEngine } from '../../packages/gateway/dist/index.js';
import { redactCapture } from '../../packages/redactor/dist/index.js';
import {
  createLocalStorageRuntime,
  decryptAes256Gcm,
  encryptAes256Gcm,
} from '../../packages/storage/dist/index.js';

const tmpDirs: string[] = [];
function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'traceforge-unit-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Storage & AES-256-GCM Encrypted Vault', () => {
  it('encrypts/decrypts with tamper detection and enforces per-user credential isolation', async () => {
    const key = crypto.randomBytes(32);
    const enc = encryptAes256Gcm('top-secret-token', key);
    expect(enc).not.toContain('top-secret-token');
    expect(decryptAes256Gcm(enc, key)).toBe('top-secret-token');

    // Tampered ciphertext must throw
    const tampered = enc.slice(0, -4) + 'AAAA';
    expect(() => decryptAes256Gcm(tampered, key)).toThrow();

    const dir = makeTmpDir();
    const rt = createLocalStorageRuntime({
      dataDir: path.join(dir, 'data'),
      vaultDir: path.join(dir, 'vault'),
    });
    try {
      await rt.vault.putCredential(
        { connectorId: 'erp', scope: 'per-user', subjectId: 'user-a' },
        { strategy: 'bearer-jwt', secrets: { accessToken: 'token-for-user-a-only' } },
      );
      await rt.vault.putCredential(
        { connectorId: 'erp', scope: 'per-user', subjectId: 'user-b' },
        { strategy: 'bearer-jwt', secrets: { accessToken: 'token-for-user-b-only' } },
      );

      const credA = await rt.vault.getCredential({
        connectorId: 'erp',
        scope: 'per-user',
        subjectId: 'user-a',
      });
      const credB = await rt.vault.getCredential({
        connectorId: 'erp',
        scope: 'per-user',
        subjectId: 'user-b',
      });
      expect(credA?.payload.secrets.accessToken).toBe('token-for-user-a-only');
      expect(credB?.payload.secrets.accessToken).toBe('token-for-user-b-only');

      // Metadata readout NEVER leaks raw secret values
      const meta = await rt.vault.listMetadata('erp');
      expect(JSON.stringify(meta)).not.toContain('token-for-user-a-only');

      // per-user scope without explicit subject MUST be rejected by auth-runtime
      await expect(
        resolveScopedCredential({
          connectorId: 'erp',
          baseUrl: 'https://erp.corp',
          authConfig: {
            strategies: ['bearer-jwt'],
            identityModes: ['per-user'],
            defaultIdentityMode: 'per-user',
            requiresCustomSigner: false,
            mfaSupported: false,
          },
          identityScope: 'per-user',
          subjectId: 'default',
          vault: rt.vault,
          transport: { send: async () => ({ status: 200, statusText: 'OK', headers: {}, bodyText: '{}' }) },
        }),
      ).rejects.toMatchObject({ code: ErrorCodes.IDENTITY_SCOPE_VIOLATION });
    } finally {
      rt.close();
    }
  });
});

describe('Multi-Source Capture (HAR, cURL, OpenAPI, Windows Desktop Proxy)', () => {
  it('ingests HAR 1.2, Windows/Unix cURL, OpenAPI 3.1, and records HTTP traffic via Desktop Proxy', async () => {
    const harCap = ingestHarContent({
      appId: 'oa',
      harJson: {
        log: {
          entries: [
            {
              request: {
                method: 'GET',
                url: 'https://oa.corp/api/v1/orders/42?page=1',
                headers: [{ name: 'Authorization', value: 'Bearer secret_har_token_999' }],
              },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: { mimeType: 'application/json', text: '{"id":42,"total":100}' },
              },
            },
          ],
        },
      },
    });
    expect(harCap.exchanges).toHaveLength(1);
    expect(harCap.exchanges[0]!.request.query.page).toBe('1');

    // Windows cmd ^ line continuation cURL
    const curlCap = ingestCurlCommands({
      appId: 'oa',
      commands: [
        `curl -X POST ^\n "https://oa.corp/api/v1/orders" ^\n -H "X-API-Key: mykey123456" ^\n -d '{"item":"laptop"}'`,
      ],
    });
    expect(curlCap.exchanges[0]!.request.method).toBe('POST');
    expect(curlCap.exchanges[0]!.request.bodyJson).toEqual({ item: 'laptop' });

    const openapiCap = ingestOpenApiContent({
      appId: 'oa',
      specJson: {
        openapi: '3.1.0',
        servers: [{ url: 'https://oa.corp' }],
        paths: {
          '/api/v1/users/{id}': {
            get: {
              summary: 'Get user',
              responses: {
                '200': {
                  content: {
                    'application/json': {
                      schema: { type: 'object', properties: { id: { type: 'string' } } },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });
    expect(openapiCap.exchanges).toHaveLength(1);

    // Real desktop-proxy capture test (simulating Windows .NET/WPF client via HTTP proxy)
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ app: 'win-erp', status: 'ok' }));
    });
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    const upPort = (upstream.address() as { port: number }).port;
    const proxy = await startDesktopProxyCapture({
      appId: 'win-erp',
      baseUrl: `http://127.0.0.1:${upPort}`,
    });

    try {
      // Send request through proxy
      await new Promise<void>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: proxy.port,
            path: `http://127.0.0.1:${upPort}/api/desktop/ping`,
            method: 'GET',
            headers: { 'User-Agent': 'CorpERP-Windows/4.2 (.NET 8)' },
          },
          (res) => {
            res.resume();
            res.on('end', () => resolve());
          },
        );
        req.on('error', reject);
        req.end();
      });

      expect(proxy.getExchangesCount()).toBe(1);
      expect(proxy.windowsSetupHints.length).toBeGreaterThan(0);
      const desktopCapture = await proxy.stopAndExport();
      expect(desktopCapture.source).toBe('desktop-proxy');
      expect(desktopCapture.exchanges[0]!.response.bodyJson).toEqual({ app: 'win-erp', status: 'ok' });
    } finally {
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });
});

describe('Redactor, Analyzer & Optional LLM Adapter', () => {
  it('scrubs secrets/PII, preserves CSRF/signer topology, filters noise, and supports optional LLM refinement', async () => {
    const fakeJwt =
      Buffer.from(JSON.stringify({ alg: 'HS256' })).toString('base64url') +
      '.' +
      Buffer.from(JSON.stringify({ sub: 'u1', iat: 1000, exp: 1900 })).toString('base64url') +
      '.' +
      'signature_bytes_placeholder_abc';

    const raw = ingestHarContent({
      appId: 'crm',
      harJson: {
        log: {
          entries: [
            {
              _resourceType: 'stylesheet',
              request: { method: 'GET', url: 'https://crm.corp/app.css', headers: [] },
              response: { status: 200, headers: [], content: { mimeType: 'text/css', text: 'body{}' } },
            },
            {
              _resourceType: 'xhr',
              request: { method: 'POST', url: 'https://crm.corp/telemetry/beacon', headers: [] },
              response: { status: 200, headers: [], content: { mimeType: 'application/json', text: '{}' } },
            },
            {
              _resourceType: 'xhr',
              request: {
                method: 'POST',
                url: 'https://crm.corp/api/auth/login',
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                postData: { text: JSON.stringify({ username: 'bob', password: 'SuperSecretPassword!' }) },
              },
              response: {
                status: 200,
                headers: [
                  { name: 'Set-Cookie', value: 'crm_sid=raw_sid_999; HttpOnly' },
                  { name: 'Set-Cookie', value: 'crm_csrf=raw_csrf_888; Path=/' },
                ],
                content: {
                  mimeType: 'application/json',
                  text: JSON.stringify({ accessToken: fakeJwt, email: 'bob@corp.com', phone: '13912345678' }),
                },
              },
            },
            {
              _resourceType: 'xhr',
              request: {
                method: 'POST',
                url: 'https://crm.corp/api/deals/DL-1001',
                headers: [
                  { name: 'Authorization', value: `Bearer ${fakeJwt}` },
                  { name: 'Cookie', value: 'crm_sid=raw_sid_999; crm_csrf=raw_csrf_888' },
                  { name: 'X-CSRF-Token', value: 'raw_csrf_888' },
                  { name: 'X-Corp-Signature', value: 'deadbeef0123456789' },
                  { name: 'X-Corp-Timestamp', value: '1700000000' },
                ],
                postData: { text: JSON.stringify({ stage: 'won' }) },
              },
              response: {
                status: 200,
                headers: [{ name: 'content-type', value: 'application/json' }],
                content: {
                  mimeType: 'application/json',
                  text: JSON.stringify({ id: 'DL-1001', stage: 'won', _uiMeta: { color: 'green' } }),
                },
              },
            },
          ],
        },
      },
    });

    const sanitized = redactCapture(raw);
    const serialized = JSON.stringify(sanitized);
    expect(serialized).not.toContain('SuperSecretPassword!');
    expect(serialized).not.toContain(fakeJwt);
    expect(serialized).not.toContain('raw_sid_999');
    expect(serialized).not.toContain('raw_csrf_888');
    expect(serialized).not.toContain('bob@corp.com');
    expect(serialized).not.toContain('13912345678');

    expect(sanitized.authTopology.detectedStrategies).toContain('bearer-jwt');
    expect(sanitized.authTopology.detectedStrategies).toContain('cookie-csrf');
    expect(sanitized.authTopology.detectedStrategies).toContain('custom-signer');
    expect(sanitized.authTopology.suspectedDynamicSigners[0]?.signatureHeader).toBe('X-Corp-Signature');
    expect(sanitized.authTopology.csrfBindings[0]?.sourceCookie).toBe('crm_csrf');

    const detReport = await analyzeTraceBundle(sanitized, { llmMode: 'off' });
    expect(detReport.noiseFilterSummary.droppedExchanges).toBe(2);
    const dealEp = detReport.endpoints.find((e) => e.pathTemplate === '/api/deals/:dealId');
    expect(dealEp).toBeDefined();
    expect(dealEp?.requiresCustomSigner).toBe(true);
    expect(detReport.recommendedTools[0]?.suggestedOmitFields).toContain('_uiMeta');

    // Verify optional pluggable LLM adapter
    const mockLlm: LlmProvider = {
      name: 'mock-llm',
      model: 'mock-1',
      async completeJson() {
        return JSON.stringify({
          tools: [
            {
              name: 'advance_deal_stage',
              description: 'Advance a CRM deal to a new sales pipeline stage.',
              riskLevel: 'write',
              idempotent: false,
              supportsDryRun: true,
              operationIds: [dealEp!.id],
              suggestedOmitFields: ['_uiMeta'],
            },
          ],
        });
      },
    };
    const llmReport = await analyzeTraceBundle(sanitized, { llmProvider: mockLlm });
    expect(llmReport.mode).toBe('llm-refined');
    expect(llmReport.recommendedTools[0]?.name).toBe('advance_deal_stage');
  });
});

describe('Connector SDK Shaper, DesktopDriver Contract & Policy Engine', () => {
  it('shapes oversized responses, resolves registered Windows UIA drivers, and enforces policy & rate limits', async () => {
    const huge = {
      items: Array.from({ length: 50 }, (_, i) => ({
        id: i,
        name: `Row ${i}`,
        _uiMeta: { bloat: 'x'.repeat(200) },
      })),
    };
    const shaped = shapeResponseForAgent(huge, { maxItems: 5, omitFields: ['_uiMeta'] });
    expect(shaped.truncated).toBe(true);
    const data = shaped.data as { items: Array<Record<string, unknown>>; _meta: { truncated: boolean } };
    expect(data.items).toHaveLength(5);
    expect(data.items[0]!._uiMeta).toBeUndefined();
    expect(data._meta.truncated).toBe(true);

    // DesktopDriver extension contract
    registerDesktopDriver({
      driverName: 'mock-win-uia',
      platform: 'windows-uia',
      async healthCheck() {
        return { healthy: true, message: 'Windows UIA bridge ready' };
      },
      async execute(_cap, req) {
        return { ok: true, data: { clicked: req.automationId }, durationMs: 5 };
      },
    });
    const drv = getDesktopDriver('mock-win-uia');
    const uiRes = await drv.execute(
      { driverName: 'mock-win-uia', platform: 'windows-uia', processName: 'legacy-erp.exe' },
      { action: 'click', automationId: 'btnApprove' },
    );
    expect(uiRes.ok).toBe(true);
    expect(uiRes.data).toEqual({ clicked: 'btnApprove' });

    // Policy Engine specificity & rate limiting
    const policy = new PolicyEngine([
      {
        connectorId: '*',
        toolName: '*',
        riskLevel: 'destructive',
        action: 'require_approval',
      },
      {
        connectorId: 'novadesk',
        toolName: 'list_tickets',
        action: 'allow',
        rateLimit: { maxRequests: 2, windowMs: 60_000 },
      },
    ]);

    expect(
      policy.evaluate({
        connectorId: 'novadesk',
        toolName: 'delete_ticket',
        riskLevel: 'destructive',
        callerId: 'agent-1',
      }).action,
    ).toBe('require_approval');

    expect(
      policy.evaluate({
        connectorId: 'novadesk',
        toolName: 'list_tickets',
        riskLevel: 'read',
        callerId: 'agent-1',
      }).rateLimited,
    ).toBe(false);
    expect(
      policy.evaluate({
        connectorId: 'novadesk',
        toolName: 'list_tickets',
        riskLevel: 'read',
        callerId: 'agent-1',
      }).rateLimited,
    ).toBe(false);
    expect(
      policy.evaluate({
        connectorId: 'novadesk',
        toolName: 'list_tickets',
        riskLevel: 'read',
        callerId: 'agent-1',
      }).rateLimited,
    ).toBe(true);

    // Ensure TraceForgeError serializes cleanly
    const err = new TraceForgeError({
      code: ErrorCodes.APPROVAL_REQUIRED,
      message: 'Approval needed',
      recoverable: true,
      recoveryHints: ['Approve in console'],
    });
    expect(err.httpStatus).toBe(202);
  });
});
