import fs from 'node:fs';
import path from 'node:path';
import {
  type AuthExecutionContext,
  CompositeAuthRuntime,
  IntranetHttpTransport,
} from '@traceforge/auth-runtime';
import {
  type ConnectorDefinition,
  executeOperation,
  executeTool,
  getToolMetadata,
} from '@traceforge/connector-sdk';
import {
  ConnectorManifestSchema,
  ErrorCodes,
  type IdentityScope,
  type SanitizedTraceBundle,
  TraceForgeError,
  type VerificationCheckResult,
  type VerificationReport,
  VerificationReportSchema,
  type VerificationTier,
} from '@traceforge/core';
import { scanTextForRawSecrets } from '@traceforge/redactor';
import type { SecretVaultAdapter } from '@traceforge/storage';
import { startTraceReplayServer } from './replay-server.js';

export interface VerifyConnectorOptions {
  tiers: VerificationTier[];
  connectorDir?: string;
  sanitizedBundle?: SanitizedTraceBundle;
  vault?: SecretVaultAdapter;
  identityScope?: IdentityScope;
  subjectId?: string;
  overrideBaseUrl?: string;
  /** Sample inputs keyed by tool name or operation id for L1/L2/L3 verification */
  sampleInputs?: Record<string, Record<string, unknown>>;
  /** L3 controlled write opt-in flags */
  l3DryRunOnly?: boolean;
  l3AllowWriteEnv?: string;
  l3ConfirmToken?: string;
  l3Cleanup?: () => Promise<void>;
}

function collectFilesRecursive(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

function synthesizeInputFromJsonSchema(schema: Record<string, unknown>): Record<string, unknown> {
  const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set((schema.required as string[] | undefined) ?? []);
  const out: Record<string, unknown> = {};

  for (const [key, prop] of Object.entries(props)) {
    if (!required.has(key) && Object.keys(props).length > 4) continue;
    if (prop.default !== undefined) {
      out[key] = prop.default;
      continue;
    }
    if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      out[key] = prop.enum[0];
      continue;
    }
    switch (prop.type) {
      case 'integer':
      case 'number':
        out[key] = 1;
        break;
      case 'boolean':
        out[key] = false;
        break;
      case 'array':
        out[key] = [];
        break;
      case 'object':
        out[key] = {};
        break;
      case 'string':
      default:
        out[key] = key.toLowerCase().includes('id') ? 'TKT-1001' : 'sample';
        break;
    }
  }
  return out;
}

/**
 * Tier L0: Static contract validation, schema compilation, risk classification audit,
 * and raw-secret / raw-capture leakage scanning.
 */
export async function runTierL0(
  connector: ConnectorDefinition,
  connectorDir?: string,
): Promise<VerificationCheckResult[]> {
  const checks: VerificationCheckResult[] = [];

  // 1. Manifest schema validation
  const t0 = Date.now();
  const manifestRes = ConnectorManifestSchema.safeParse(connector.manifest);
  checks.push({
    id: 'l0.manifest',
    tier: 'L0',
    name: 'Manifest Schema Integrity',
    passed: manifestRes.success,
    skipped: false,
    durationMs: Date.now() - t0,
    message: manifestRes.success
      ? `Manifest valid for connector "${connector.manifest.id}" v${connector.manifest.version}`
      : `Manifest validation failed: ${manifestRes.error.message}`,
  });

  // 2. Dual-layer tool contracts & risk annotations
  const t1 = Date.now();
  const toolIssues: string[] = [];
  if (connector.tools.length === 0) {
    toolIssues.push('Connector defines zero Agent Tools.');
  }
  for (const tool of connector.tools) {
    const meta = getToolMetadata(tool);
    if (!meta.riskLevel) toolIssues.push(`Tool "${tool.name}" missing riskLevel.`);
    if (meta.description.length < 12) {
      toolIssues.push(`Tool "${tool.name}" description too short for LLM discovery.`);
    }
    if (!meta.inputJsonSchema || typeof meta.inputJsonSchema !== 'object') {
      toolIssues.push(`Tool "${tool.name}" failed JSON Schema compilation.`);
    }
    if (meta.riskLevel !== 'read' && !meta.supportsDryRun) {
      toolIssues.push(`Mutating tool "${tool.name}" (${meta.riskLevel}) should support dry-run.`);
    }
  }
  checks.push({
    id: 'l0.tool_contracts',
    tier: 'L0',
    name: 'Tool Risk Annotations & Schema Contracts',
    passed: toolIssues.length === 0,
    skipped: false,
    durationMs: Date.now() - t1,
    message:
      toolIssues.length === 0
        ? `All ${connector.tools.length} tools pass riskLevel, dry-run, and JSON Schema contracts.`
        : toolIssues.join(' '),
    ...(toolIssues.length > 0 ? { details: { toolIssues } } : {}),
  });

  // 3. Static secret & raw trace leak scan
  const t2 = Date.now();
  if (connectorDir && fs.existsSync(connectorDir)) {
    const files = collectFilesRecursive(connectorDir);
    const leaks: Array<{ file: string; kind: string; excerpt: string }> = [];
    for (const file of files) {
      if (file.endsWith('.raw.json')) {
        leaks.push({ file, kind: 'raw_capture_file', excerpt: path.basename(file) });
        continue;
      }
      if (!/\.(ts|js|json|md|yaml|yml)$/i.test(file)) continue;
      const content = fs.readFileSync(file, 'utf8');
      for (const finding of scanTextForRawSecrets(content)) {
        leaks.push({ file: path.relative(connectorDir, file), ...finding });
      }
    }
    checks.push({
      id: 'l0.secret_scan',
      tier: 'L0',
      name: 'Zero Raw Secrets / Raw Captures Scan',
      passed: leaks.length === 0,
      skipped: false,
      durationMs: Date.now() - t2,
      message:
        leaks.length === 0
          ? `Scanned ${files.length} files in connector directory; zero raw secrets detected.`
          : `Detected ${leaks.length} potential secret or raw capture leaks.`,
      ...(leaks.length > 0 ? { details: { leaks } } : {}),
    });
  } else {
    checks.push({
      id: 'l0.secret_scan',
      tier: 'L0',
      name: 'Zero Raw Secrets / Raw Captures Scan',
      passed: true,
      skipped: true,
      durationMs: Date.now() - t2,
      message: 'No connectorDir provided; skipped filesystem secret scan.',
    });
  }

  return checks;
}

/**
 * Tier L1: Deterministic offline trace replay + fault injection (401 refresh, 429 retry,
 * 500 error shaping, secret-leak guard assertion).
 */
export async function runTierL1(
  connector: ConnectorDefinition,
  bundle: SanitizedTraceBundle | undefined,
  vault: SecretVaultAdapter | undefined,
  sampleInputs?: Record<string, Record<string, unknown>>,
): Promise<VerificationCheckResult[]> {
  if (!bundle || !vault) {
    return [
      {
        id: 'l1.replay_setup',
        tier: 'L1',
        name: 'Offline Replay Environment',
        passed: false,
        skipped: true,
        durationMs: 0,
        message: 'L1 requires both sanitizedBundle and vault.',
      },
    ];
  }

  const checks: VerificationCheckResult[] = [];
  const replay = await startTraceReplayServer(bundle);
  const transport = new IntranetHttpTransport({ timeoutMs: 5000 });
  const authRuntime = new CompositeAuthRuntime();
  const scope: IdentityScope = connector.manifest.auth.defaultIdentityMode;
  const subjectId = scope === 'per-user' ? 'l1-replay-user' : 'default';
  const probeSecret = 'TF_L1_VAULT_PROBE_SECRET_999999';

  // Seed ephemeral test credential in vault for replay
  const credKey = { connectorId: connector.manifest.id, scope, subjectId };
  const priorCred = await vault.getCredential(credKey);
  await vault.putCredential(credKey, {
    strategy: connector.manifest.auth.strategies[0] ?? 'none',
    secrets: {
      accessToken: 'replay_initial_access_token_12345',
      refreshToken: 'replay_initial_refresh_token_67890',
      cookies: 'nd_sid=replay_sid_12345; nd_csrf=replay_csrf_12345',
      csrfToken: 'replay_csrf_12345',
      apiKey: 'replay_api_key_12345',
      hmacSecret: probeSecret,
      username: 'replay-bot',
      password: 'replay-password-12345',
    },
  });

  const authCtx: AuthExecutionContext = {
    connectorId: connector.manifest.id,
    baseUrl: connector.manifest.baseUrl,
    overrideBaseUrl: replay.baseUrl,
    authConfig: connector.manifest.auth,
    identityScope: scope,
    subjectId,
    vault,
    transport,
    customSigner: connector.customSigner,
  };

  try {
    // 1. Replay every read tool against sanitized trace server
    const readTools = connector.tools.filter((t) => t.riskLevel === 'read');
    for (const tool of readTools) {
      const start = Date.now();
      const meta = getToolMetadata(tool);
      const input = sampleInputs?.[tool.name] ?? synthesizeInputFromJsonSchema(meta.inputJsonSchema);
      try {
        const res = await executeTool(tool, input, authCtx, {
          authRuntime,
          defaultHeaders: connector.manifest.defaultHeaders,
          retryBaseDelayMs: 10,
        });
        checks.push({
          id: `l1.tool.${tool.name}`,
          tier: 'L1',
          name: `Replay Read Tool: ${tool.name}`,
          passed: res.ok,
          skipped: false,
          durationMs: Date.now() - start,
          message: `Replayed "${tool.name}" (${res.byteLength} bytes, truncated=${res.truncated}).`,
        });
      } catch (err) {
        checks.push({
          id: `l1.tool.${tool.name}`,
          tier: 'L1',
          name: `Replay Read Tool: ${tool.name}`,
          passed: false,
          skipped: false,
          durationMs: Date.now() - start,
          message: `Replay failed for "${tool.name}": ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    // 2. Verify dry-run on mutating tools causes zero side effects
    const writeTools = connector.tools.filter((t) => t.riskLevel !== 'read');
    for (const tool of writeTools) {
      const start = Date.now();
      const meta = getToolMetadata(tool);
      const input = sampleInputs?.[tool.name] ?? synthesizeInputFromJsonSchema(meta.inputJsonSchema);
      const beforeCount = replay.requestLog.length;
      try {
        const res = await executeTool(tool, input, authCtx, {
          authRuntime,
          defaultHeaders: connector.manifest.defaultHeaders,
          dryRun: true,
          retryBaseDelayMs: 10,
        });
        const zeroRequestsSent = replay.requestLog.length === beforeCount;
        checks.push({
          id: `l1.dryrun.${tool.name}`,
          tier: 'L1',
          name: `Dry-Run Safety Check: ${tool.name}`,
          passed: res.ok && res.dryRun && zeroRequestsSent,
          skipped: false,
          durationMs: Date.now() - start,
          message: zeroRequestsSent
            ? `Dry-run validated "${tool.name}" without sending upstream HTTP mutation.`
            : `Dry-run unexpectedly sent HTTP traffic for "${tool.name}".`,
        });
      } catch (err) {
        checks.push({
          id: `l1.dryrun.${tool.name}`,
          tier: 'L1',
          name: `Dry-Run Safety Check: ${tool.name}`,
          passed: false,
          skipped: false,
          durationMs: Date.now() - start,
          message: `Dry-run failed for "${tool.name}": ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    // 3. Fault Injection Suite using the first GET operation
    const firstGetOp = connector.operations.find((op) => op.method === 'GET');
    if (firstGetOp) {
      const opInput =
        sampleInputs?.[firstGetOp.id] ??
        synthesizeInputFromJsonSchema(getToolMetadata(readTools[0] ?? connector.tools[0]!).inputJsonSchema);

      // 3a. 401 Auth Refresh Retry Fault Injection
      if (connector.manifest.auth.refreshPath || connector.manifest.auth.loginPath) {
        const t401 = Date.now();
        replay.setFault({ nextFaultStatus: 401 });
        try {
          await executeOperation(firstGetOp, opInput, authCtx, {
            authRuntime,
            defaultHeaders: connector.manifest.defaultHeaders,
            retryBaseDelayMs: 10,
          });
          checks.push({
            id: 'l1.fault.401_refresh',
            tier: 'L1',
            name: 'Fault Injection: 401 Auto-Refresh & Retry',
            passed: true,
            skipped: false,
            durationMs: Date.now() - t401,
            message: `Operation "${firstGetOp.id}" automatically refreshed credentials and succeeded after injected 401.`,
          });
        } catch (err) {
          checks.push({
            id: 'l1.fault.401_refresh',
            tier: 'L1',
            name: 'Fault Injection: 401 Auto-Refresh & Retry',
            passed: false,
            skipped: false,
            durationMs: Date.now() - t401,
            message: `401 auto-refresh failed: ${err instanceof Error ? err.message : String(err)}`,
          });
        }
      }

      // 3b. 429 Rate-Limit Backoff Retry Fault Injection
      if (firstGetOp.maxRetries > 0) {
        const t429 = Date.now();
        replay.setFault({ nextFaultStatus: 429 });
        try {
          await executeOperation(firstGetOp, opInput, authCtx, {
            authRuntime,
            defaultHeaders: connector.manifest.defaultHeaders,
            retryBaseDelayMs: 10,
          });
          checks.push({
            id: 'l1.fault.429_retry',
            tier: 'L1',
            name: 'Fault Injection: 429 Backoff Retry',
            passed: true,
            skipped: false,
            durationMs: Date.now() - t429,
            message: `Operation "${firstGetOp.id}" recovered gracefully from injected HTTP 429.`,
          });
        } catch (err) {
          checks.push({
            id: 'l1.fault.429_retry',
            tier: 'L1',
            name: 'Fault Injection: 429 Backoff Retry',
            passed: false,
            skipped: false,
            durationMs: Date.now() - t429,
            message: `429 retry failed: ${err instanceof Error ? err.message : String(err)}`,
          });
        }
      }

      // 3c. Secret Leak Guard Assertion
      const tLeak = Date.now();
      replay.setFault({ injectLeakSecret: probeSecret });
      try {
        await executeOperation(firstGetOp, opInput, authCtx, {
          authRuntime,
          defaultHeaders: connector.manifest.defaultHeaders,
          retryBaseDelayMs: 10,
        });
        checks.push({
          id: 'l1.fault.secret_leak_guard',
          tier: 'L1',
          name: 'Fault Injection: Outbound Secret Leak Guard',
          passed: false,
          skipped: false,
          durationMs: Date.now() - tLeak,
          message: 'Secret Leak Guard failed to block a response containing a verbatim vault secret!',
        });
      } catch (err) {
        const blockedProperly =
          err instanceof TraceForgeError && err.code === ErrorCodes.SECRET_LEAK_DETECTED;
        checks.push({
          id: 'l1.fault.secret_leak_guard',
          tier: 'L1',
          name: 'Fault Injection: Outbound Secret Leak Guard',
          passed: blockedProperly,
          skipped: false,
          durationMs: Date.now() - tLeak,
          message: blockedProperly
            ? 'Secret Leak Guard successfully intercepted verbatim vault secret before reaching LLM.'
            : `Unexpected error during secret leak test: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  } finally {
    // Restore original vault state so L1 leaves zero test contamination
    if (priorCred) {
      await vault.putCredential(credKey, priorCred.payload);
    } else {
      await vault.deleteCredential(credKey);
    }
    await transport.close();
    await replay.close();
  }

  return checks;
}

/**
 * Tier L2: Live Read-Only Smoke Test.
 * Hard-blocks every write/destructive tool at engine level so production data can NEVER be mutated.
 */
export async function runTierL2(
  connector: ConnectorDefinition,
  vault: SecretVaultAdapter | undefined,
  options: {
    identityScope?: IdentityScope;
    subjectId?: string;
    overrideBaseUrl?: string;
    sampleInputs?: Record<string, Record<string, unknown>>;
  },
): Promise<VerificationCheckResult[]> {
  if (!vault) {
    return [
      {
        id: 'l2.setup',
        tier: 'L2',
        name: 'Live Read-Only Smoke Setup',
        passed: false,
        skipped: true,
        durationMs: 0,
        message: 'L2 requires a configured SecretVaultAdapter.',
      },
    ];
  }

  const checks: VerificationCheckResult[] = [];
  const transport = new IntranetHttpTransport(connector.manifest.transport);
  const authRuntime = new CompositeAuthRuntime();
  const scope = options.identityScope ?? connector.manifest.auth.defaultIdentityMode;
  const subjectId = options.subjectId ?? 'default';

  const authCtx: AuthExecutionContext = {
    connectorId: connector.manifest.id,
    baseUrl: connector.manifest.baseUrl,
    overrideBaseUrl: options.overrideBaseUrl,
    authConfig: connector.manifest.auth,
    identityScope: scope,
    subjectId,
    vault,
    transport,
    customSigner: connector.customSigner,
  };

  try {
    // 1. Live Auth Health Check
    const tAuth = Date.now();
    const health = await authRuntime.checkHealth(authCtx);
    checks.push({
      id: 'l2.auth_health',
      tier: 'L2',
      name: 'Live Auth Health Probe',
      passed: health.status === 'healthy',
      skipped: false,
      durationMs: Date.now() - tAuth,
      message: health.message,
      details: { status: health.status, ...(health.mfaReauthHint ? { mfaReauthHint: health.mfaReauthHint } : {}) },
    });

    // 2. Execute ONLY read tools; hard-block write/destructive tools
    for (const tool of connector.tools) {
      if (tool.riskLevel !== 'read') {
        checks.push({
          id: `l2.blocked.${tool.name}`,
          tier: 'L2',
          name: `Read-Only Guard: ${tool.name} (${tool.riskLevel})`,
          passed: true,
          skipped: true,
          durationMs: 0,
          message: `Hard-blocked mutating tool "${tool.name}" (${tool.riskLevel}) during L2 read-only smoke tier.`,
        });
        continue;
      }

      const start = Date.now();
      const meta = getToolMetadata(tool);
      const input =
        options.sampleInputs?.[tool.name] ?? synthesizeInputFromJsonSchema(meta.inputJsonSchema);
      try {
        const res = await executeTool(tool, input, authCtx, {
          authRuntime,
          defaultHeaders: connector.manifest.defaultHeaders,
        });
        checks.push({
          id: `l2.read.${tool.name}`,
          tier: 'L2',
          name: `Live Read Smoke: ${tool.name}`,
          passed: res.ok,
          skipped: false,
          durationMs: Date.now() - start,
          message: `Live read "${tool.name}" succeeded (${res.byteLength} bytes, truncated=${res.truncated}).`,
        });
      } catch (err) {
        checks.push({
          id: `l2.read.${tool.name}`,
          tier: 'L2',
          name: `Live Read Smoke: ${tool.name}`,
          passed: false,
          skipped: false,
          durationMs: Date.now() - start,
          message: `Live read "${tool.name}" failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  } finally {
    await transport.close();
  }

  return checks;
}

/**
 * Tier L3: Controlled Write Verification.
 * Defaults strictly to dry-run; live execution requires BOTH `l3AllowWriteEnv` and `l3ConfirmToken`.
 */
export async function runTierL3(
  connector: ConnectorDefinition,
  vault: SecretVaultAdapter | undefined,
  options: VerifyConnectorOptions,
): Promise<VerificationCheckResult[]> {
  if (!vault) {
    return [
      {
        id: 'l3.setup',
        tier: 'L3',
        name: 'Controlled Write Verification Setup',
        passed: false,
        skipped: true,
        durationMs: 0,
        message: 'L3 requires a configured SecretVaultAdapter.',
      },
    ];
  }

  const checks: VerificationCheckResult[] = [];
  const transport = new IntranetHttpTransport(connector.manifest.transport);
  const authRuntime = new CompositeAuthRuntime();
  const scope = options.identityScope ?? connector.manifest.auth.defaultIdentityMode;
  const subjectId = options.subjectId ?? 'default';

  const authCtx: AuthExecutionContext = {
    connectorId: connector.manifest.id,
    baseUrl: connector.manifest.baseUrl,
    overrideBaseUrl: options.overrideBaseUrl,
    authConfig: connector.manifest.auth,
    identityScope: scope,
    subjectId,
    vault,
    transport,
    customSigner: connector.customSigner,
  };

  const allowLiveWrite =
    options.l3DryRunOnly === false &&
    Boolean(options.l3AllowWriteEnv) &&
    Boolean(options.l3ConfirmToken);

  try {
    const mutatingTools = connector.tools.filter((t) => t.riskLevel !== 'read');
    for (const tool of mutatingTools) {
      const start = Date.now();
      const meta = getToolMetadata(tool);
      const input =
        options.sampleInputs?.[tool.name] ?? synthesizeInputFromJsonSchema(meta.inputJsonSchema);

      const useDryRun = !allowLiveWrite || tool.riskLevel === 'destructive';
      try {
        const res = await executeTool(tool, input, authCtx, {
          authRuntime,
          defaultHeaders: connector.manifest.defaultHeaders,
          dryRun: useDryRun,
        });
        checks.push({
          id: `l3.${useDryRun ? 'dryrun' : 'live'}.${tool.name}`,
          tier: 'L3',
          name: `L3 ${useDryRun ? 'Dry-Run' : `Live (${options.l3AllowWriteEnv})`}: ${tool.name}`,
          passed: res.ok,
          skipped: false,
          durationMs: Date.now() - start,
          message: useDryRun
            ? `Validated "${tool.name}" via safe dry-run (no upstream mutation).`
            : `Executed controlled live write "${tool.name}" in env "${options.l3AllowWriteEnv}".`,
        });
      } catch (err) {
        checks.push({
          id: `l3.${useDryRun ? 'dryrun' : 'live'}.${tool.name}`,
          tier: 'L3',
          name: `L3 ${useDryRun ? 'Dry-Run' : 'Live'}: ${tool.name}`,
          passed: false,
          skipped: false,
          durationMs: Date.now() - start,
          message: `L3 check failed for "${tool.name}": ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }

    if (allowLiveWrite && options.l3Cleanup) {
      const tClean = Date.now();
      await options.l3Cleanup();
      checks.push({
        id: 'l3.cleanup',
        tier: 'L3',
        name: 'Controlled Write Rollback/Cleanup',
        passed: true,
        skipped: false,
        durationMs: Date.now() - tClean,
        message: 'Post-verification cleanup hook completed.',
      });
    }
  } finally {
    await transport.close();
  }

  return checks;
}

export async function verifyConnector(
  connector: ConnectorDefinition,
  options: VerifyConnectorOptions,
): Promise<VerificationReport> {
  const allChecks: VerificationCheckResult[] = [];

  for (const tier of options.tiers) {
    if (tier === 'L0') {
      allChecks.push(...(await runTierL0(connector, options.connectorDir)));
    } else if (tier === 'L1') {
      allChecks.push(
        ...(await runTierL1(
          connector,
          options.sanitizedBundle,
          options.vault,
          options.sampleInputs,
        )),
      );
    } else if (tier === 'L2') {
      allChecks.push(
        ...(await runTierL2(connector, options.vault, {
          identityScope: options.identityScope,
          subjectId: options.subjectId,
          overrideBaseUrl: options.overrideBaseUrl,
          sampleInputs: options.sampleInputs,
        })),
      );
    } else if (tier === 'L3') {
      allChecks.push(...(await runTierL3(connector, options.vault, options)));
    }
  }

  const failed = allChecks.filter((c) => !c.passed && !c.skipped).length;
  const skipped = allChecks.filter((c) => c.skipped).length;
  const passedCount = allChecks.filter((c) => c.passed && !c.skipped).length;

  return VerificationReportSchema.parse({
    connectorId: connector.manifest.id,
    tiersRun: options.tiers,
    passed: failed === 0,
    executedAt: new Date().toISOString(),
    summary: {
      total: allChecks.length,
      passed: passedCount,
      failed,
      skipped,
    },
    checks: allChecks,
  });
}
