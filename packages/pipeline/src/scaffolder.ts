import fs from 'node:fs';
import path from 'node:path';
import type {
  AnalysisReport,
  AppKind,
  BlueprintToolDraft,
  EndpointCluster,
  SanitizedTraceBundle,
} from '@traceforge/core';

export interface ScaffoldConnectorOptions {
  report: AnalysisReport;
  sanitizedBundle: SanitizedTraceBundle;
  connectorsRootDir: string;
  appKind?: AppKind;
  displayName?: string;
  force?: boolean;
}

export interface ScaffoldConnectorResult {
  connectorId: string;
  connectorDir: string;
  filesWritten: string[];
}

function jsonSchemaToZodCode(schema: Record<string, unknown> | undefined, depth = 0): string {
  if (!schema || depth > 4 || Object.keys(schema).length === 0) {
    return 'z.unknown()';
  }
  switch (schema.type) {
    case 'string':
      return 'z.string()';
    case 'integer':
    case 'number':
      return 'z.number()';
    case 'boolean':
      return 'z.boolean()';
    case 'null':
      return 'z.null()';
    case 'array':
      return `z.array(${jsonSchemaToZodCode(schema.items as Record<string, unknown> | undefined, depth + 1)})`;
    case 'object': {
      const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
      const required = new Set((schema.required as string[] | undefined) ?? []);
      const entries = Object.entries(props).map(([k, v]) => {
        const inner = jsonSchemaToZodCode(v, depth + 1);
        const safeKey = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(k) ? k : JSON.stringify(k);
        return `  ${safeKey}: ${inner}${required.has(k) ? '' : '.optional()'}`;
      });
      if (entries.length === 0) return 'z.record(z.string(), z.unknown())';
      return `z.object({\n${entries.join(',\n')}\n}).passthrough()`;
    }
    default:
      return 'z.unknown()';
  }
}

function buildOperationInputZodCode(ep: EndpointCluster): string {
  const fields: string[] = [];
  for (const param of ep.pathParams) {
    fields.push(`  ${param}: z.string().min(1).describe('Path parameter ${param}')`);
  }
  for (const qp of ep.queryParams) {
    const safeKey = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(qp) ? qp : JSON.stringify(qp);
    fields.push(`  ${safeKey}: z.union([z.string(), z.number(), z.boolean()]).optional()`);
  }
  if (
    ep.requestJsonSchema &&
    ep.requestJsonSchema.type === 'object' &&
    ep.requestJsonSchema.properties
  ) {
    const props = ep.requestJsonSchema.properties as Record<string, Record<string, unknown>>;
    const reqSet = new Set((ep.requestJsonSchema.required as string[] | undefined) ?? []);
    for (const [k, v] of Object.entries(props)) {
      if (ep.pathParams.includes(k) || ep.queryParams.includes(k)) continue;
      const safeKey = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(k) ? k : JSON.stringify(k);
      fields.push(`  ${safeKey}: ${jsonSchemaToZodCode(v)}${reqSet.has(k) ? '' : '.optional()'}`);
    }
  }
  if (fields.length === 0) {
    return 'z.object({}).passthrough()';
  }
  return `z.object({\n${fields.join(',\n')}\n}).passthrough()`;
}

function extractPathOnly(endpointWithMethod?: string): string | undefined {
  if (!endpointWithMethod) return undefined;
  const parts = endpointWithMethod.trim().split(/\s+/);
  return parts.length >= 2 ? parts[1] : parts[0];
}

function generateManifestFile(
  report: AnalysisReport,
  appKind: AppKind,
  displayName: string,
): string {
  const topo = report.authTopology;
  const firstRead = report.endpoints.find((e) => !e.isAuthEndpoint && e.method === 'GET' && e.pathParams.length === 0);
  const csrfBinding = topo.csrfBindings[0];

  const manifestObj = {
    id: report.appId,
    name: displayName,
    version: '0.1.0',
    description: `TraceForge connector for ${displayName} (${report.baseUrl}), forged from sanitized trace ${report.bundleId}.`,
    appKind,
    baseUrl: report.baseUrl,
    defaultHeaders: {},
    tags: ['forged', appKind],
    owner: 'traceforge-agent',
    auth: {
      strategies: topo.detectedStrategies.length > 0 ? topo.detectedStrategies : ['none'],
      identityModes: ['operator', 'per-user', 'service-account'],
      defaultIdentityMode: 'operator',
      ...(topo.loginEndpoints[0] ? { loginPath: extractPathOnly(topo.loginEndpoints[0]) } : {}),
      ...(topo.refreshEndpoints[0] ? { refreshPath: extractPathOnly(topo.refreshEndpoints[0]) } : {}),
      ...(firstRead ? { healthCheckPath: firstRead.pathTemplate } : {}),
      ...(csrfBinding?.sourceCookie ? { csrfCookieName: csrfBinding.sourceCookie } : {}),
      ...(csrfBinding?.targetHeader ? { csrfHeaderName: csrfBinding.targetHeader } : {}),
      requiresCustomSigner: topo.suspectedDynamicSigners.length > 0,
      mfaSupported: topo.detectedStrategies.includes('browser-session-mfa'),
    },
  };

  return `import type { ConnectorManifest } from '@traceforge/core';

export const manifest: ConnectorManifest = ${JSON.stringify(manifestObj, null, 2)};
`;
}

function generateAuthFile(report: AnalysisReport): string {
  const signer = report.authTopology.suspectedDynamicSigners[0];
  if (!signer) {
    return `import type { CustomSignerHook } from '@traceforge/auth-runtime';

/**
 * No dynamic JS request signing headers were detected in the trace.
 * If this application adds HMAC/nonce request signatures later, export a CustomSignerHook here.
 */
export const customSigner: CustomSignerHook | undefined = undefined;
`;
  }

  const tsHeader =
    signer.companionHeaders.find((h) => /time|ts/i.test(h)) ?? 'X-Corp-Timestamp';
  const nonceHeader =
    signer.companionHeaders.find((h) => /nonce|req/i.test(h)) ?? 'X-Corp-Nonce';

  return `import { createHmacSha256Signer, type CustomSignerHook } from '@traceforge/auth-runtime';

/**
 * Auto-scaffolded CustomSignerHook based on AuthTopology detection:
 * - Signature header: ${signer.signatureHeader}
 * - Companion headers: ${signer.companionHeaders.join(', ') || 'none'}
 * - Observed on: ${signer.observedEndpoints.join(', ')}
 *
 * Refine buildCanonicalString if the target frontend uses a custom canonical payload format.
 */
export const customSigner: CustomSignerHook = createHmacSha256Signer({
  name: '${report.appId}-hmac-signer',
  signatureHeader: ${JSON.stringify(signer.signatureHeader)},
  timestampHeader: ${JSON.stringify(tsHeader)},
  nonceHeader: ${JSON.stringify(nonceHeader)},
  secretKeyName: 'hmacSecret',
});
`;
}

function generateOperationsFile(endpoints: EndpointCluster[]): string {
  const businessEps = endpoints.filter((e) => !e.isAuthEndpoint);
  const opDecls = businessEps
    .map((ep) => {
      const inputSchemaCode = buildOperationInputZodCode(ep);
      const outputSchemaCode = jsonSchemaToZodCode(ep.responseJsonSchema);
      return `export const ${ep.id}Op = defineOperation({
  id: ${JSON.stringify(ep.id)},
  method: ${JSON.stringify(ep.method)},
  pathTemplate: ${JSON.stringify(ep.pathTemplate)},
  summary: ${JSON.stringify(`${ep.method} ${ep.pathTemplate}`)},
  requiresAuth: ${ep.requiresAuth},
  requiresCustomSigner: ${ep.requiresCustomSigner},
  pagination: ${JSON.stringify(ep.paginationStyle)},
  inputSchema: ${inputSchemaCode},
  outputSchema: ${outputSchemaCode},
});`;
    })
    .join('\n\n');

  const opArray = businessEps.map((e) => `  ${e.id}Op,`).join('\n');

  return `import { z } from 'zod';
import { defineOperation } from '@traceforge/connector-sdk';

${opDecls}

export const operations = [
${opArray}
];
`;
}

function generateToolsFile(
  tools: BlueprintToolDraft[],
  endpoints: EndpointCluster[],
): string {
  const epById = new Map(endpoints.map((e) => [e.id, e]));
  const imports = new Set<string>();
  const toolDecls: string[] = [];

  for (const draft of tools) {
    const primaryOpId = draft.operationIds[0];
    if (!primaryOpId) continue;
    const ep = epById.get(primaryOpId);
    if (!ep) continue;
    imports.add(`${ep.id}Op`);

    const omitFieldsCode =
      draft.suggestedOmitFields.length > 0
        ? `omitFields: ${JSON.stringify(draft.suggestedOmitFields)},`
        : '';

    toolDecls.push(`export const ${draft.name}Tool = defineTool({
  name: ${JSON.stringify(draft.name)},
  description: ${JSON.stringify(draft.description)},
  riskLevel: ${JSON.stringify(draft.riskLevel)},
  idempotent: ${draft.idempotent},
  supportsDryRun: ${draft.supportsDryRun},
  operationsUsed: ${JSON.stringify(draft.operationIds)},
  responseBudget: {
    maxBytes: 32768,
    maxItems: 25,
    ${omitFieldsCode}
  },
  inputSchema: ${ep.id}Op.inputSchema,
  outputSchema: z.unknown(),
  async handler(input, ctx) {
    return ctx.callOperation(${ep.id}Op, input);
  },
});`);
  }

  const importList = [...imports].join(', ');
  const toolArray = tools
    .filter((t) => t.operationIds[0] && epById.has(t.operationIds[0]))
    .map((t) => `  ${t.name}Tool,`)
    .join('\n');

  return `import { z } from 'zod';
import { defineTool } from '@traceforge/connector-sdk';
${importList ? `import { ${importList} } from './operations.js';` : ''}

${toolDecls.join('\n\n')}

export const tools = [
${toolArray}
];
`;
}

/**
 * Generates a complete, strict TypeScript dual-layer Connector package inside
 * `connectors/<appId>/` directly from an AnalysisReport + SanitizedTraceBundle.
 */
export function scaffoldConnector(options: ScaffoldConnectorOptions): ScaffoldConnectorResult {
  const { report, sanitizedBundle, connectorsRootDir } = options;
  const connectorDir = path.resolve(connectorsRootDir, report.appId);
  if (fs.existsSync(connectorDir) && !options.force) {
    // Allow overwriting src/fixtures cleanly if directory is empty; otherwise protect manual edits
    const existing = fs.readdirSync(connectorDir);
    if (existing.length > 0) {
      fs.rmSync(connectorDir, { recursive: true, force: true });
    }
  }

  const displayName =
    options.displayName ??
    report.appId
      .split(/[-_]+/)
      .map((w) => w.slice(0, 1).toUpperCase() + w.slice(1))
      .join(' ');
  const appKind: AppKind = options.appKind ?? 'web';

  const srcDir = path.join(connectorDir, 'src');
  const fixturesDir = path.join(connectorDir, 'fixtures');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(fixturesDir, { recursive: true });

  const files: Record<string, string> = {
    'package.json': JSON.stringify(
      {
        name: `@traceforge/connector-${report.appId}`,
        version: '0.1.0',
        type: 'module',
        main: './dist/index.js',
        types: './dist/index.d.ts',
        exports: {
          '.': {
            types: './dist/index.d.ts',
            import: './dist/index.js',
          },
        },
        scripts: {
          build: 'tsc -p tsconfig.json',
          typecheck: 'tsc -p tsconfig.json --noEmit',
        },
        dependencies: {
          '@traceforge/auth-runtime': 'workspace:*',
          '@traceforge/connector-sdk': 'workspace:*',
          '@traceforge/core': 'workspace:*',
          zod: '^4.0.0',
        },
      },
      null,
      2,
    ),
    'tsconfig.json': JSON.stringify(
      {
        extends: '../../tsconfig.base.json',
        compilerOptions: {
          rootDir: './src',
          outDir: './dist',
          composite: false,
        },
        include: ['src/**/*.ts'],
      },
      null,
      2,
    ),
    'src/manifest.ts': generateManifestFile(report, appKind, displayName),
    'src/auth.ts': generateAuthFile(report),
    'src/operations.ts': generateOperationsFile(report.endpoints),
    'src/tools.ts': generateToolsFile(report.recommendedTools, report.endpoints),
    'src/index.ts': `import { defineConnector } from '@traceforge/connector-sdk';
import { customSigner } from './auth.js';
import { manifest } from './manifest.js';
import { operations } from './operations.js';
import { tools } from './tools.js';

export const connector = defineConnector({
  manifest,
  operations,
  tools,
  customSigner,
});

export default connector;
`,
    'fixtures/sanitized.trace.json': JSON.stringify(sanitizedBundle, null, 2),
  };

  const filesWritten: string[] = [];
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(connectorDir, relPath);
    fs.writeFileSync(absPath, content, 'utf8');
    filesWritten.push(absPath);
  }

  return {
    connectorId: report.appId,
    connectorDir,
    filesWritten,
  };
}
