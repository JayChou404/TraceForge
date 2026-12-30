import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { analyzeTraceBundle } from '@traceforge/analyzer';
import {
  captureWithPlaywright,
  detectSystemBrowserExecutable,
  ingestCurlCommands,
  ingestHarFile,
  ingestOpenApiFile,
  readRawCapture,
  startDesktopProxyCapture,
  writeRawCapture,
} from '@traceforge/capture';
import {
  AnalysisReportSchema,
  type AppKind,
  type AuthStrategyType,
  ErrorCodes,
  type IdentityScope,
  SanitizedTraceBundleSchema,
  TraceForgeError,
  type VerificationTier,
  errEnvelope,
  okEnvelope,
} from '@traceforge/core';
import {
  generateOpenApiSpec,
  generateTypeScriptSdkSource,
  startMcpStdioServer,
} from '@traceforge/exporters';
import {
  ConnectorRegistry,
  GatewayExecutor,
  startGatewayServer,
} from '@traceforge/gateway';
import { PipelineStateMachine, scaffoldConnector } from '@traceforge/pipeline';
import { redactCapture } from '@traceforge/redactor';
import { createLocalStorageRuntime } from '@traceforge/storage';
import { verifyConnector } from '@traceforge/verifier';

function printResult(
  commandName: string,
  jsonMode: boolean,
  data: unknown,
  nextCmd?: string,
): void {
  if (jsonMode) {
    process.stdout.write(JSON.stringify(okEnvelope(commandName, data, nextCmd), null, 2) + '\n');
  } else {
    console.log(`[TraceForge] ${commandName}: OK`);
    console.log(JSON.stringify(data, null, 2));
    if (nextCmd) console.log(`\nNext recommended command:\n  ${nextCmd}`);
  }
}

function printError(commandName: string, jsonMode: boolean, err: unknown): never {
  const envelope = errEnvelope(commandName, err);
  if (jsonMode) {
    process.stdout.write(JSON.stringify(envelope, null, 2) + '\n');
  } else {
    console.error(`[TraceForge ERROR] (${envelope.error?.code}): ${envelope.error?.message}`);
    if (envelope.error?.recoveryHints?.length) {
      console.error('Recovery hints:');
      for (const h of envelope.error.recoveryHints) console.error(`  - ${h}`);
    }
  }
  process.exit(1);
}

function parseKeyValueArgs(items: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const item of items) {
    const idx = item.indexOf('=');
    if (idx > 0) {
      out[item.slice(0, idx)] = item.slice(idx + 1);
    }
  }
  return out;
}

function resolveWorkspaceDir(dirOpt?: string): string {
  return path.resolve(dirOpt ?? process.cwd());
}

export function createCliProgram(): Command {
  const program = new Command();

  program
    .name('traceforge')
    .description(
      'TraceForge — Agent-Native Engineering Framework for forging enterprise apps into MCP, OpenAPI/REST, and CLI/SDK interfaces.',
    )
    .version('0.1.0')
    .option('--json', 'Emit deterministic machine-readable JSON envelope', false)
    .option('--workspace <dir>', 'Workspace root directory (defaults to CWD)');

  const getRuntime = () => {
    const opts = program.opts<{ json?: boolean; workspace?: string }>();
    const root = resolveWorkspaceDir(opts.workspace);
    const storage = createLocalStorageRuntime({
      dataDir: path.join(root, '.traceforge', 'data'),
      vaultDir: path.join(root, '.traceforge', 'vault'),
    });
    const rawDir = path.join(root, '.traceforge', 'raw');
    const artifactsDir = path.join(root, '.traceforge', 'artifacts');
    const connectorsDir = path.join(root, 'connectors');
    const consoleDistDir = path.join(root, 'packages', 'console', 'dist');
    const pipeline = new PipelineStateMachine(storage.store);
    return {
      json: Boolean(opts.json),
      root,
      rawDir,
      artifactsDir,
      connectorsDir,
      consoleDistDir,
      storage,
      pipeline,
    };
  };

  // =========================================================================
  // pipeline init | status | next | list
  // =========================================================================
  const pipelineCmd = program.command('pipeline').description('Manage persistent app-forging pipeline state');

  pipelineCmd
    .command('init <appId>')
    .option('--base-url <url>', 'Target application base URL')
    .action(async (appId: string, cmdOpts: { baseUrl?: string }) => {
      const rt = getRuntime();
      try {
        const state = await rt.pipeline.init(appId, cmdOpts.baseUrl);
        const next = rt.pipeline.recommendNext(state);
        printResult('pipeline.init', rt.json, { state, next }, next.command);
      } catch (err) {
        printError('pipeline.init', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  pipelineCmd
    .command('status <appId>')
    .action(async (appId: string) => {
      const rt = getRuntime();
      try {
        const state = await rt.pipeline.getStatus(appId);
        const next = rt.pipeline.recommendNext(state);
        printResult('pipeline.status', rt.json, { state, next }, next.command);
      } catch (err) {
        printError('pipeline.status', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  pipelineCmd
    .command('next <appId>')
    .action(async (appId: string) => {
      const rt = getRuntime();
      try {
        const state = await rt.pipeline.getStatus(appId);
        const next = rt.pipeline.recommendNext(state);
        printResult('pipeline.next', rt.json, next, next.command);
      } catch (err) {
        printError('pipeline.next', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  pipelineCmd.command('list').action(async () => {
    const rt = getRuntime();
    try {
      const pipelines = await rt.pipeline.listAll();
      printResult('pipeline.list', rt.json, { count: pipelines.length, pipelines });
    } catch (err) {
      printError('pipeline.list', rt.json, err);
    } finally {
      rt.storage.close();
    }
  });

  // =========================================================================
  // capture
  // =========================================================================
  program
    .command('capture <appId>')
    .description('Capture raw app traffic into gitignored .traceforge/raw/')
    .requiredOption(
      '--source <source>',
      'Capture source: playwright | cdp | electron-cdp | persistent-profile | desktop-proxy | har | curl | openapi',
    )
    .option('--url <url>', 'Target application URL')
    .option('--file <path>', 'Path to HAR, cURL script, or OpenAPI JSON file')
    .option('--cdp-url <url>', 'CDP endpoint for Chrome/Edge/Electron attach (e.g. http://127.0.0.1:9222)')
    .option('--user-data-dir <dir>', 'Persistent browser profile directory')
    .option('--headless <bool>', 'Run Playwright headless (default true)', 'true')
    .option('--wait-ms <ms>', 'Wait duration in milliseconds', '2500')
    .option('--proxy-port <port>', 'Desktop proxy listen port (for desktop-proxy source)', '8899')
    .action(
      async (
        appId: string,
        cmdOpts: {
          source: string;
          url?: string;
          file?: string;
          cdpUrl?: string;
          userDataDir?: string;
          headless: string;
          waitMs: string;
          proxyPort: string;
        },
      ) => {
        const rt = getRuntime();
        try {
          let capture;
          switch (cmdOpts.source) {
            case 'har': {
              if (!cmdOpts.file) throw new TraceForgeError({ code: ErrorCodes.VALIDATION_ERROR, message: '--file is required for HAR capture', recoverable: true });
              capture = ingestHarFile({ appId, filePath: cmdOpts.file, baseUrl: cmdOpts.url });
              break;
            }
            case 'curl': {
              if (!cmdOpts.file) throw new TraceForgeError({ code: ErrorCodes.VALIDATION_ERROR, message: '--file is required for cURL capture', recoverable: true });
              const rawText = fs.readFileSync(cmdOpts.file, 'utf8');
              const commands = rawText.split(/\n(?=curl\b)/i);
              capture = ingestCurlCommands({ appId, commands, baseUrl: cmdOpts.url });
              break;
            }
            case 'openapi': {
              if (!cmdOpts.file) throw new TraceForgeError({ code: ErrorCodes.VALIDATION_ERROR, message: '--file is required for OpenAPI capture', recoverable: true });
              capture = ingestOpenApiFile({ appId, filePath: cmdOpts.file, baseUrl: cmdOpts.url });
              break;
            }
            case 'playwright':
            case 'cdp':
            case 'electron-cdp':
            case 'persistent-profile': {
              if (!cmdOpts.url) throw new TraceForgeError({ code: ErrorCodes.VALIDATION_ERROR, message: '--url is required for browser/CDP capture', recoverable: true });
              capture = await captureWithPlaywright({
                appId,
                url: cmdOpts.url,
                cdpUrl: cmdOpts.cdpUrl,
                userDataDir: cmdOpts.userDataDir,
                headless: cmdOpts.headless !== 'false',
                idleWaitMs: Number(cmdOpts.waitMs),
                source:
                  cmdOpts.source === 'electron-cdp'
                    ? 'electron-cdp'
                    : cmdOpts.source === 'cdp'
                      ? 'cdp-attach'
                      : cmdOpts.source === 'persistent-profile'
                        ? 'persistent-profile'
                        : 'playwright-auto',
              });
              break;
            }
            case 'desktop-proxy': {
              if (!cmdOpts.url) throw new TraceForgeError({ code: ErrorCodes.VALIDATION_ERROR, message: '--url (target baseUrl) is required for desktop-proxy capture', recoverable: true });
              const handle = await startDesktopProxyCapture({
                appId,
                baseUrl: cmdOpts.url,
                listenPort: Number(cmdOpts.proxyPort),
              });
              if (!rt.json) {
                console.log(`Desktop proxy listening at ${handle.proxyUrl}`);
                for (const hint of handle.windowsSetupHints) console.log(`  - ${hint}`);
                console.log(`Recording for ${cmdOpts.waitMs}ms...`);
              }
              await new Promise((r) => setTimeout(r, Number(cmdOpts.waitMs)));
              capture = await handle.stopAndExport();
              break;
            }
            default:
              throw new TraceForgeError({
                code: ErrorCodes.VALIDATION_ERROR,
                message: `Unsupported capture source: ${cmdOpts.source}`,
                recoverable: true,
              });
          }

          const rawCapturePath = writeRawCapture(capture, rt.rawDir);
          const state = await rt.pipeline.transition(
            appId,
            'CAPTURED',
            `Captured ${capture.exchanges.length} exchanges via ${capture.source}`,
            { rawCapturePath },
            capture.baseUrl,
          );
          const next = rt.pipeline.recommendNext(state);
          printResult(
            'capture',
            rt.json,
            {
              captureId: capture.captureId,
              source: capture.source,
              exchangesCount: capture.exchanges.length,
              rawCapturePath,
            },
            next.command,
          );
        } catch (err) {
          printError('capture', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  // =========================================================================
  // redact
  // =========================================================================
  program
    .command('redact <appId>')
    .description('Mandatory redact-first step: scrub secrets & PII and extract Auth Topology')
    .option('--input <rawPath>', 'Explicit path to raw capture file')
    .action(async (appId: string, cmdOpts: { input?: string }) => {
      const rt = getRuntime();
      try {
        const state = await rt.pipeline.getStatus(appId);
        const rawPath = cmdOpts.input ?? state.artifacts.rawCapturePath;
        if (!rawPath || !fs.existsSync(rawPath)) {
          throw new TraceForgeError({
            code: ErrorCodes.NOT_FOUND,
            message: `Raw capture file not found for "${appId}". Run traceforge capture first.`,
            recoverable: true,
          });
        }
        const rawCapture = readRawCapture(rawPath);
        const bundle = redactCapture(rawCapture);

        const appArtDir = path.join(rt.artifactsDir, appId);
        fs.mkdirSync(appArtDir, { recursive: true });
        const sanitizedBundlePath = path.join(appArtDir, 'sanitized.trace.json');
        fs.writeFileSync(sanitizedBundlePath, JSON.stringify(bundle, null, 2), 'utf8');

        const updated = await rt.pipeline.transition(
          appId,
          'REDACTED',
          `Redacted ${bundle.redactionSummary.totalReplacements} secrets across ${bundle.redactionSummary.totalExchanges} exchanges`,
          { sanitizedBundlePath },
        );
        const next = rt.pipeline.recommendNext(updated);
        printResult(
          'redact',
          rt.json,
          {
            bundleId: bundle.bundleId,
            sanitizedBundlePath,
            redactionSummary: bundle.redactionSummary,
            authTopology: bundle.authTopology,
          },
          next.command,
        );
      } catch (err) {
        printError('redact', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  // =========================================================================
  // analyze
  // =========================================================================
  program
    .command('analyze <appId>')
    .description('Denoise sanitized trace, cluster endpoints, infer schemas, and draft blueprint')
    .option('--llm <mode>', 'LLM refinement mode: auto | off', 'auto')
    .action(async (appId: string, cmdOpts: { llm: string }) => {
      const rt = getRuntime();
      try {
        const state = await rt.pipeline.getStatus(appId);
        const bundlePath = state.artifacts.sanitizedBundlePath;
        if (!bundlePath || !fs.existsSync(bundlePath)) {
          throw new TraceForgeError({
            code: ErrorCodes.REDACTION_REQUIRED,
            message: `No sanitized trace bundle found for "${appId}". Run traceforge redact ${appId} first.`,
            recoverable: true,
          });
        }
        const bundle = SanitizedTraceBundleSchema.parse(
          JSON.parse(fs.readFileSync(bundlePath, 'utf8')),
        );
        const report = await analyzeTraceBundle(bundle, {
          llmMode: cmdOpts.llm === 'off' ? 'off' : 'auto',
        });

        const appArtDir = path.join(rt.artifactsDir, appId);
        fs.mkdirSync(appArtDir, { recursive: true });
        const analysisReportPath = path.join(appArtDir, 'analysis.report.json');
        fs.writeFileSync(analysisReportPath, JSON.stringify(report, null, 2), 'utf8');

        const updated = await rt.pipeline.transition(
          appId,
          'ANALYZED',
          `Analyzed ${report.endpoints.length} endpoints and drafted ${report.recommendedTools.length} tools (${report.mode})`,
          { analysisReportPath },
        );
        const next = rt.pipeline.recommendNext(updated);
        printResult(
          'analyze',
          rt.json,
          {
            mode: report.mode,
            analysisReportPath,
            noiseFilterSummary: report.noiseFilterSummary,
            endpointsCount: report.endpoints.length,
            recommendedToolsCount: report.recommendedTools.length,
            authTopology: report.authTopology,
          },
          next.command,
        );
      } catch (err) {
        printError('analyze', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  // =========================================================================
  // scaffold
  // =========================================================================
  program
    .command('scaffold <appId>')
    .description('Generate dual-layer Connector package inside connectors/<appId>/')
    .option('--app-kind <kind>', 'web | windows-desktop | electron | hybrid', 'web')
    .option('--display-name <name>', 'Human-friendly application display name')
    .option('--force', 'Overwrite existing connector files', false)
    .action(
      async (
        appId: string,
        cmdOpts: { appKind: AppKind; displayName?: string; force: boolean },
      ) => {
        const rt = getRuntime();
        try {
          const state = await rt.pipeline.getStatus(appId);
          const reportPath = state.artifacts.analysisReportPath;
          const bundlePath = state.artifacts.sanitizedBundlePath;
          if (!reportPath || !bundlePath) {
            throw new TraceForgeError({
              code: ErrorCodes.PIPELINE_STAGE_BLOCKED,
              message: `Run redact and analyze before scaffolding "${appId}".`,
              recoverable: true,
            });
          }

          const report = AnalysisReportSchema.parse(
            JSON.parse(fs.readFileSync(reportPath, 'utf8')),
          );
          const bundle = SanitizedTraceBundleSchema.parse(
            JSON.parse(fs.readFileSync(bundlePath, 'utf8')),
          );

          const result = scaffoldConnector({
            report,
            sanitizedBundle: bundle,
            connectorsRootDir: rt.connectorsDir,
            appKind: cmdOpts.appKind,
            displayName: cmdOpts.displayName,
            force: cmdOpts.force,
          });

          const updated = await rt.pipeline.transition(
            appId,
            'SCAFFOLDED',
            `Scaffolded ${result.filesWritten.length} files in ${result.connectorDir}`,
            { connectorDir: result.connectorDir },
          );
          const next = rt.pipeline.recommendNext(updated);
          printResult('scaffold', rt.json, result, next.command);
        } catch (err) {
          printError('scaffold', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  // =========================================================================
  // auth set | list | check | mfa-bootstrap
  // =========================================================================
  const authCmd = program.command('auth').description('Manage encrypted credentials & auth health');

  authCmd
    .command('set <appId>')
    .requiredOption('--strategy <strategy>', 'Auth strategy (bearer-jwt, cookie-csrf, api-key, oauth2-oidc, browser-session-mfa, custom-signer)')
    .option('--scope <scope>', 'operator | per-user | service-account', 'operator')
    .option('--subject <subjectId>', 'Subject identifier (required for per-user scope)', 'default')
    .option('--secret <k=v...>', 'Secret key=value pairs (repeatable)', (v, prev: string[]) => [...prev, v], [] as string[])
    .action(
      async (
        appId: string,
        cmdOpts: { strategy: AuthStrategyType; scope: IdentityScope; subject: string; secret: string[] },
      ) => {
        const rt = getRuntime();
        try {
          const secrets = parseKeyValueArgs(cmdOpts.secret);
          const meta = await rt.storage.vault.putCredential(
            { connectorId: appId, scope: cmdOpts.scope, subjectId: cmdOpts.subject },
            { strategy: cmdOpts.strategy, secrets },
          );
          printResult('auth.set', rt.json, meta);
        } catch (err) {
          printError('auth.set', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  authCmd
    .command('list [appId]')
    .action(async (appId?: string) => {
      const rt = getRuntime();
      try {
        const credentials = await rt.storage.vault.listMetadata(appId);
        printResult('auth.list', rt.json, { count: credentials.length, credentials });
      } catch (err) {
        printError('auth.list', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  authCmd
    .command('check <appId>')
    .option('--scope <scope>', 'Identity scope')
    .option('--subject <subjectId>', 'Subject ID', 'default')
    .action(async (appId: string, cmdOpts: { scope?: IdentityScope; subject: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        await registry.reloadFromDisk();
        const executor = new GatewayExecutor({
          registry,
          store: rt.storage.store,
          vault: rt.storage.vault,
        });
        const health = await executor.checkConnectorAuthHealth(appId, cmdOpts.scope, cmdOpts.subject);
        printResult('auth.check', rt.json, health);
      } catch (err) {
        printError('auth.check', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  authCmd
    .command('mfa-bootstrap <appId>')
    .description('Launch interactive browser or attach CDP to complete MFA/QR login and persist encrypted session into Vault')
    .requiredOption('--url <url>', 'Login URL for MFA/QR authentication')
    .option('--cdp-url <cdpUrl>', 'Attach to already-running Chrome/Edge/Electron CDP URL')
    .option('--wait-ms <ms>', 'Time to wait for manual MFA completion (ms)', '30000')
    .option('--scope <scope>', 'operator | per-user', 'operator')
    .option('--subject <subjectId>', 'Subject identifier', 'default')
    .action(
      async (
        appId: string,
        cmdOpts: { url: string; cdpUrl?: string; waitMs: string; scope: IdentityScope; subject: string },
      ) => {
        const rt = getRuntime();
        try {
          const tempStatePath = path.join(rt.root, '.traceforge', 'sessions', `${appId}.storage.json`);
          await captureWithPlaywright({
            appId,
            url: cmdOpts.url,
            cdpUrl: cmdOpts.cdpUrl,
            headless: false,
            idleWaitMs: Number(cmdOpts.waitMs),
            exportStorageStatePath: tempStatePath,
          });
          const storageStateJson = fs.readFileSync(tempStatePath, 'utf8');
          // Immediately delete plaintext temp file after encrypting into Vault!
          fs.rmSync(tempStatePath, { force: true });

          const meta = await rt.storage.vault.putCredential(
            { connectorId: appId, scope: cmdOpts.scope, subjectId: cmdOpts.subject },
            {
              strategy: 'browser-session-mfa',
              secrets: { storageStateJson },
              metadata: { loginUrl: cmdOpts.url, bootstrappedAt: new Date().toISOString() },
            },
          );
          printResult('auth.mfa-bootstrap', rt.json, meta, `traceforge auth check ${appId} --json`);
        } catch (err) {
          printError('auth.mfa-bootstrap', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  // =========================================================================
  // verify
  // =========================================================================
  program
    .command('verify <appId>')
    .description('Run 4-tier anti-corruption verification (L0, L1, L2, L3)')
    .option('--tier <tiers>', 'Comma-separated tiers: L0,L1,L2,L3 or all', 'L0,L1')
    .option('--dry-run', 'Force L3 dry-run only (default true)', true)
    .option('--allow-write-env <env>', 'Explicit isolated env name for L3 live write test')
    .option('--confirm-token <token>', 'Explicit confirmation token for L3 live write test')
    .option('--override-base-url <url>', 'Override upstream base URL during verification')
    .action(
      async (
        appId: string,
        cmdOpts: {
          tier: string;
          dryRun: boolean;
          allowWriteEnv?: string;
          confirmToken?: string;
          overrideBaseUrl?: string;
        },
      ) => {
        const rt = getRuntime();
        try {
          const tiers: VerificationTier[] =
            cmdOpts.tier.toLowerCase() === 'all'
              ? ['L0', 'L1', 'L2', 'L3']
              : (cmdOpts.tier.split(',').map((t) => t.trim().toUpperCase()) as VerificationTier[]);

          const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
          const connectorDir = path.join(rt.connectorsDir, appId);
          const connector = await registry.loadConnectorFromDir(connectorDir);

          const fixturePath = path.join(connectorDir, 'fixtures', 'sanitized.trace.json');
          const sanitizedBundle = fs.existsSync(fixturePath)
            ? SanitizedTraceBundleSchema.parse(JSON.parse(fs.readFileSync(fixturePath, 'utf8')))
            : undefined;

          const report = await verifyConnector(connector, {
            tiers,
            connectorDir,
            sanitizedBundle,
            vault: rt.storage.vault,
            overrideBaseUrl: cmdOpts.overrideBaseUrl,
            l3DryRunOnly: !(cmdOpts.allowWriteEnv && cmdOpts.confirmToken),
            l3AllowWriteEnv: cmdOpts.allowWriteEnv,
            l3ConfirmToken: cmdOpts.confirmToken,
          });

          if (report.passed) {
            const highest = tiers.includes('L3')
              ? 'READY_FOR_DEPLOY'
              : tiers.includes('L2')
                ? 'VERIFIED_L2'
                : tiers.includes('L1')
                  ? 'VERIFIED_L1'
                  : 'VERIFIED_L0';
            await rt.pipeline.transition(
              appId,
              highest,
              `Passed verification tiers: ${tiers.join(',')}`,
              { lastVerificationReport: report },
            );
          }

          if (!report.passed) {
            printError(
              'verify',
              rt.json,
              new TraceForgeError({
                code: ErrorCodes.VERIFICATION_FAILED,
                message: `Verification failed (${report.summary.failed} failing checks across ${tiers.join(',')})`,
                recoverable: true,
                details: { report },
              }),
            );
          }

          printResult('verify', rt.json, report);
        } catch (err) {
          printError('verify', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  // =========================================================================
  // serve (Unified Gateway + Web Console)
  // =========================================================================
  program
    .command('serve')
    .description('Start TraceForge Unified Gateway (MCP Streamable HTTP + OpenAPI/REST + Web Admin Console)')
    .option('--host <host>', 'Bind host', process.env.TRACEFORGE_HOST ?? '127.0.0.1')
    .option('--port <port>', 'Bind port', process.env.TRACEFORGE_PORT ?? '4780')
    .action(async (cmdOpts: { host: string; port: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        const reloadReport = await registry.reloadFromDisk();
        const handle = await startGatewayServer({
          registry,
          store: rt.storage.store,
          vault: rt.storage.vault,
          consoleDistDir: rt.consoleDistDir,
          host: cmdOpts.host,
          port: Number(cmdOpts.port),
        });
        console.log(`TraceForge Gateway & Console running at ${handle.url}`);
        console.log(`  - MCP Hub (Streamable HTTP): ${handle.url}/mcp`);
        console.log(`  - OpenAPI 3.1 Spec:          ${handle.url}/openapi.json`);
        console.log(`  - Loaded Connectors:         ${reloadReport.loaded.join(', ') || '(none yet)'}`);
      } catch (err) {
        rt.storage.close();
        printError('serve', rt.json, err);
      }
    });

  // =========================================================================
  // mcp (Stdio MCP Server)
  // =========================================================================
  program
    .command('mcp')
    .description('Start stdio MCP Server for local Coding Agents / Claude Desktop / Cursor')
    .option('--connector <appId>', 'Expose only a single connector (un-namespaced)')
    .action(async (cmdOpts: { connector?: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        await registry.reloadFromDisk();
        const executor = new GatewayExecutor({
          registry,
          store: rt.storage.store,
          vault: rt.storage.vault,
        });
        const connectors = cmdOpts.connector
          ? [registry.get(cmdOpts.connector)].filter((c): c is NonNullable<typeof c> => Boolean(c))
          : registry.list();

        await startMcpStdioServer({
          connectors,
          invokeTool: (req) => executor.invoke(req),
          namespaceTools: !cmdOpts.connector && connectors.length > 1,
        });
      } catch (err) {
        rt.storage.close();
        printError('mcp', rt.json, err);
      }
    });

  // =========================================================================
  // invoke
  // =========================================================================
  program
    .command('invoke <appId> <toolName>')
    .description('Invoke a Connector tool directly from CLI with full policy & audit enforcement')
    .option('--input <json>', 'JSON input payload', '{}')
    .option('--dry-run', 'Preview planned request without mutating upstream state', false)
    .option('--scope <scope>', 'Identity scope (operator | per-user | service-account)')
    .option('--subject <subjectId>', 'Subject identifier')
    .option('--approval-ticket <ticketId>', 'Approved ticket ID for destructive tools')
    .action(
      async (
        appId: string,
        toolName: string,
        cmdOpts: {
          input: string;
          dryRun: boolean;
          scope?: IdentityScope;
          subject?: string;
          approvalTicket?: string;
        },
      ) => {
        const rt = getRuntime();
        try {
          const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
          await registry.reloadFromDisk();
          const executor = new GatewayExecutor({
            registry,
            store: rt.storage.store,
            vault: rt.storage.vault,
          });
          const input = JSON.parse(cmdOpts.input) as Record<string, unknown>;
          const outcome = await executor.invoke({
            connectorId: appId,
            toolName,
            input,
            surface: 'cli',
            callerId: 'traceforge-cli',
            identityScope: cmdOpts.scope,
            subjectId: cmdOpts.subject,
            dryRun: cmdOpts.dryRun,
            approvalTicketId: cmdOpts.approvalTicket,
          });
          printResult('invoke', rt.json, outcome);
        } catch (err) {
          printError('invoke', rt.json, err);
        } finally {
          rt.storage.close();
        }
      },
    );

  // =========================================================================
  // approvals list | approve | reject
  // =========================================================================
  const approvalsCmd = program.command('approvals').description('Manage pending write/destructive approval tickets');

  approvalsCmd.command('list').action(async () => {
    const rt = getRuntime();
    try {
      const tickets = await rt.storage.store.listApprovalTickets({ limit: 50 });
      const safe = tickets.map(({ rawArgsEncrypted: _hidden, ...rest }) => rest);
      printResult('approvals.list', rt.json, { count: safe.length, tickets: safe });
    } catch (err) {
      printError('approvals.list', rt.json, err);
    } finally {
      rt.storage.close();
    }
  });

  approvalsCmd
    .command('approve <ticketId>')
    .option('--by <approver>', 'Approver identity', 'cli-operator')
    .option('--note <note>', 'Approval note')
    .action(async (ticketId: string, cmdOpts: { by: string; note?: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        await registry.reloadFromDisk();
        const executor = new GatewayExecutor({
          registry,
          store: rt.storage.store,
          vault: rt.storage.vault,
        });
        const result = await executor.approveAndExecuteTicket(ticketId, cmdOpts.by, cmdOpts.note);
        printResult('approvals.approve', rt.json, {
          ticketId: result.ticket.ticketId,
          status: result.ticket.status,
          outcome: result.outcome,
        });
      } catch (err) {
        printError('approvals.approve', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  approvalsCmd
    .command('reject <ticketId>')
    .option('--by <approver>', 'Rejector identity', 'cli-operator')
    .option('--note <note>', 'Rejection reason')
    .action(async (ticketId: string, cmdOpts: { by: string; note?: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        const executor = new GatewayExecutor({
          registry,
          store: rt.storage.store,
          vault: rt.storage.vault,
        });
        const ticket = await executor.rejectTicket(ticketId, cmdOpts.by, cmdOpts.note);
        printResult('approvals.reject', rt.json, {
          ticketId: ticket.ticketId,
          status: ticket.status,
        });
      } catch (err) {
        printError('approvals.reject', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  // =========================================================================
  // deploy bundle
  // =========================================================================
  const deployCmd = program.command('deploy').description('Export standalone connector deployment bundles & SDKs');

  deployCmd
    .command('bundle <appId>')
    .option('--out <dir>', 'Output bundle directory')
    .action(async (appId: string, cmdOpts: { out?: string }) => {
      const rt = getRuntime();
      try {
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        const connector = await registry.loadConnectorFromDir(path.join(rt.connectorsDir, appId));
        const outDir = path.resolve(cmdOpts.out ?? path.join(rt.root, '.traceforge', 'bundles', appId));
        fs.mkdirSync(outDir, { recursive: true });

        const openApiPath = path.join(outDir, 'openapi.json');
        const sdkPath = path.join(outDir, `${appId}.client.ts`);
        const mcpConfigPath = path.join(outDir, 'mcp-client-config.json');

        fs.writeFileSync(
          openApiPath,
          JSON.stringify(generateOpenApiSpec([connector]), null, 2),
          'utf8',
        );
        fs.writeFileSync(sdkPath, generateTypeScriptSdkSource(connector), 'utf8');
        fs.writeFileSync(
          mcpConfigPath,
          JSON.stringify(
            {
              mcpServers: {
                [appId]: {
                  transport: 'streamable-http',
                  url: `http://127.0.0.1:4780/mcp/${appId}`,
                },
                [`${appId}-stdio`]: {
                  command: 'node',
                  args: ['packages/cli/dist/bin.js', 'mcp', '--connector', appId],
                },
              },
            },
            null,
            2,
          ),
          'utf8',
        );

        await rt.pipeline.transition(appId, 'DEPLOYED', `Exported deployment bundle to ${outDir}`);
        printResult('deploy.bundle', rt.json, {
          appId,
          outDir,
          files: [openApiPath, sdkPath, mcpConfigPath],
          dockerBuildHint: `docker build -f deploy/Dockerfile.connector --build-arg CONNECTOR_ID=${appId} -t traceforge-${appId}:latest .`,
        });
      } catch (err) {
        printError('deploy.bundle', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  // =========================================================================
  // doctor
  // =========================================================================
  program
    .command('doctor')
    .description('Verify local TraceForge environment, browser availability, storage, and connectors')
    .action(async () => {
      const rt = getRuntime();
      try {
        const browserPath = detectSystemBrowserExecutable();
        const registry = new ConnectorRegistry({ connectorsDir: rt.connectorsDir });
        const reloadReport = await registry.reloadFromDisk();
        const pipelines = await rt.pipeline.listAll();
        const creds = await rt.storage.vault.listMetadata();
        printResult('doctor', rt.json, {
          nodeVersion: process.version,
          platform: process.platform,
          browserDetected: browserPath ?? 'not-found (will fallback to playwright bundled)',
          consoleBuilt: fs.existsSync(path.join(rt.consoleDistDir, 'index.html')),
          connectorsLoaded: reloadReport.loaded,
          connectorsFailed: reloadReport.failed,
          pipelinesCount: pipelines.length,
          vaultCredentialsCount: creds.length,
        });
      } catch (err) {
        printError('doctor', rt.json, err);
      } finally {
        rt.storage.close();
      }
    });

  return program;
}
