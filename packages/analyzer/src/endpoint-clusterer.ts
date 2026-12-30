import type {
  AuthTopology,
  BlueprintToolDraft,
  EndpointCluster,
  PaginationStyle,
  RawHttpExchange,
  RiskLevel,
} from '@traceforge/core';
import { detectBloatedFields, inferMergedSchema } from './schema-inferrer.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC_ID_REGEX = /^\d+$/;
const OBJECT_ID_REGEX = /^[0-9a-f]{24}$/i;
const PREFIXED_ID_REGEX = /^[A-Z]{2,6}[-_]\d{2,}$/;

function isDynamicIdSegment(seg: string): boolean {
  return (
    UUID_REGEX.test(seg) ||
    NUMERIC_ID_REGEX.test(seg) ||
    OBJECT_ID_REGEX.test(seg) ||
    PREFIXED_ID_REGEX.test(seg) ||
    seg.startsWith('sample_')
  );
}

function singularize(word: string): string {
  if (word.endsWith('ies') && word.length > 3) return `${word.slice(0, -3)}y`;
  if (word.endsWith('s') && !word.endsWith('ss') && word.length > 2) return word.slice(0, -1);
  return word;
}

export function parameterizePathname(pathname: string): {
  template: string;
  params: string[];
} {
  const segments = pathname.split('/').filter(Boolean);
  const params: string[] = [];
  const outSegments: string[] = [];

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (isDynamicIdSegment(seg)) {
      const prev = segments[i - 1];
      const baseName = prev && !prev.startsWith(':') && !/^v\d+$/i.test(prev) ? `${singularize(prev)}Id` : 'id';
      const paramName = params.includes(baseName) ? `${baseName}${params.length + 1}` : baseName;
      params.push(paramName);
      outSegments.push(`:${paramName}`);
    } else {
      outSegments.push(seg);
    }
  }

  return {
    template: '/' + outSegments.join('/'),
    params,
  };
}

function toCamelOperationId(method: string, pathTemplate: string): string {
  const cleaned = pathTemplate
    .replace(/^\/api(\/v\d+)?/i, '')
    .split('/')
    .filter(Boolean);

  const verbMap: Record<string, string> = {
    GET: 'get',
    POST: 'create',
    PUT: 'replace',
    PATCH: 'update',
    DELETE: 'delete',
    HEAD: 'head',
  };
  let verb = verbMap[method] ?? method.toLowerCase();
  const hasTrailingParam = cleaned[cleaned.length - 1]?.startsWith(':');
  if (method === 'GET' && !hasTrailingParam && cleaned.length > 0 && cleaned[cleaned.length - 1]!.endsWith('s')) {
    verb = 'list';
  }

  const parts = cleaned.map((seg) => {
    if (seg.startsWith(':')) {
      return `By${seg.slice(1, 2).toUpperCase()}${seg.slice(2)}`;
    }
    return seg
      .replace(/[^a-zA-Z0-9]+/g, ' ')
      .trim()
      .split(/\s+/)
      .map((w) => w.slice(0, 1).toUpperCase() + w.slice(1))
      .join('');
  });

  const combined = `${verb}${parts.join('')}`;
  return combined.replace(/[^a-zA-Z0-9_]/g, '') || `${verb}Root`;
}

function camelToSnake(input: string): string {
  return input
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9_]/g, '_')
    .toLowerCase()
    .replace(/_+/g, '_')
    .replace(/^_|_$/g, '');
}

function inferRiskLevel(method: string, pathTemplate: string): RiskLevel {
  const lower = pathTemplate.toLowerCase();
  if (method === 'DELETE' || /\/(delete|remove|purge|destroy|revoke|terminate)\b/.test(lower)) {
    return 'destructive';
  }
  if (method === 'GET' || method === 'HEAD') {
    return 'read';
  }
  return 'write';
}

function detectPagination(
  queryParams: string[],
  responseSamples: unknown[],
): PaginationStyle {
  const qSet = new Set(queryParams.map((q) => q.toLowerCase()));
  if (qSet.has('cursor') || qSet.has('next_cursor') || qSet.has('after')) return 'cursor';
  if (qSet.has('offset')) return 'offset';
  if (qSet.has('page') || qSet.has('page_num') || qSet.has('pagenum')) return 'page';

  for (const sample of responseSamples) {
    if (sample && typeof sample === 'object' && !Array.isArray(sample)) {
      const obj = sample as Record<string, unknown>;
      if ('nextCursor' in obj || 'next_cursor' in obj) return 'cursor';
      if ('page' in obj && ('total' in obj || 'totalPages' in obj)) return 'page';
      if ('offset' in obj && 'limit' in obj) return 'offset';
    }
  }
  return 'none';
}

export function clusterEndpoints(
  exchanges: RawHttpExchange[],
  authTopology: AuthTopology,
): {
  endpoints: EndpointCluster[];
  recommendedTools: BlueprintToolDraft[];
} {
  const groups = new Map<
    string,
    {
      method: RawHttpExchange['request']['method'];
      pathTemplate: string;
      pathParams: string[];
      exchanges: RawHttpExchange[];
    }
  >();

  for (const ex of exchanges) {
    let pathname = '/';
    try {
      pathname = new URL(ex.request.url).pathname;
    } catch {
      pathname = ex.request.url;
    }
    const { template, params } = parameterizePathname(pathname);
    const key = `${ex.request.method} ${template}`;
    const existing = groups.get(key);
    if (existing) {
      existing.exchanges.push(ex);
    } else {
      groups.set(key, {
        method: ex.request.method,
        pathTemplate: template,
        pathParams: params,
        exchanges: [ex],
      });
    }
  }

  const signerHeaders = new Set(
    authTopology.suspectedDynamicSigners.map((s) => s.signatureHeader.toLowerCase()),
  );
  const authPathSet = new Set(
    [...authTopology.loginEndpoints, ...authTopology.refreshEndpoints].map((e) => e.toLowerCase()),
  );

  const usedIds = new Set<string>();
  const endpoints: EndpointCluster[] = [];

  for (const group of groups.values()) {
    let opId = toCamelOperationId(group.method, group.pathTemplate);
    let suffix = 2;
    while (usedIds.has(opId)) {
      opId = `${opId}${suffix++}`;
    }
    usedIds.add(opId);

    const querySet = new Set<string>();
    const statusSet = new Set<number>();
    const actionSet = new Set<string>();
    let requiresAuth = false;
    let requiresCustomSigner = false;

    const reqBodies: unknown[] = [];
    const resBodies: unknown[] = [];

    for (const ex of group.exchanges) {
      for (const qk of Object.keys(ex.request.query)) querySet.add(qk);
      statusSet.add(ex.response.status);
      if (ex.actionContext) actionSet.add(ex.actionContext);

      for (const hk of Object.keys(ex.request.headers)) {
        const lk = hk.toLowerCase();
        if (lk === 'authorization' || lk === 'cookie' || lk.includes('csrf') || lk.includes('api-key')) {
          requiresAuth = true;
        }
        if (signerHeaders.has(lk)) {
          requiresCustomSigner = true;
        }
      }

      if (ex.request.bodyJson !== undefined) reqBodies.push(ex.request.bodyJson);
      if (ex.response.bodyJson !== undefined && ex.response.status < 400) {
        resBodies.push(ex.response.bodyJson);
      }
    }

    const endpointSig = `${group.method} ${group.pathTemplate}`.toLowerCase();
    const isAuthEndpoint =
      authPathSet.has(endpointSig) || /\/auth\/(login|refresh|logout|csrf|token)\b/i.test(group.pathTemplate);

    const queryParams = [...querySet].sort();
    const requestJsonSchema = inferMergedSchema(reqBodies);
    const responseJsonSchema = inferMergedSchema(resBodies);

    endpoints.push({
      id: opId,
      method: group.method,
      pathTemplate: group.pathTemplate,
      pathParams: group.pathParams,
      queryParams,
      sampleCount: group.exchanges.length,
      statusCodes: [...statusSet].sort((a, b) => a - b),
      requiresAuth,
      requiresCustomSigner,
      suggestedRiskLevel: inferRiskLevel(group.method, group.pathTemplate),
      paginationStyle: detectPagination(queryParams, resBodies),
      requestJsonSchema,
      responseJsonSchema,
      sampleActions: [...actionSet],
      isAuthEndpoint,
    });
  }

  // Generate semantic tool drafts for non-auth business endpoints
  const recommendedTools: BlueprintToolDraft[] = endpoints
    .filter((ep) => !ep.isAuthEndpoint)
    .map((ep) => {
      const snake = camelToSnake(ep.id);
      const omitFields = detectBloatedFields(ep.responseJsonSchema);
      const riskVerb =
        ep.suggestedRiskLevel === 'read'
          ? 'Read/query'
          : ep.suggestedRiskLevel === 'destructive'
            ? 'Permanently delete or irreversibly modify'
            : 'Create or update';

      return {
        name: snake,
        description: `${riskVerb} resource via ${ep.method} ${ep.pathTemplate}${
          ep.sampleActions.length > 0 ? ` (observed during: ${ep.sampleActions.slice(0, 2).join(', ')})` : ''
        }.`,
        riskLevel: ep.suggestedRiskLevel,
        idempotent: ep.method === 'GET' || ep.method === 'PUT' || ep.method === 'DELETE',
        supportsDryRun: ep.suggestedRiskLevel !== 'read',
        operationIds: [ep.id],
        suggestedOmitFields: omitFields,
      };
    });

  return { endpoints, recommendedTools };
}
