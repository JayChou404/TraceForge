import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  ErrorCodes,
  type HttpMethod,
  HttpMethodSchema,
  type RawCapture,
  RawCaptureSchema,
  type RawHttpExchange,
  TraceForgeError,
} from '@traceforge/core';

interface OpenApiLikeDoc {
  openapi?: string;
  swagger?: string;
  servers?: Array<{ url: string }>;
  host?: string;
  basePath?: string;
  paths?: Record<string, Record<string, Record<string, unknown>>>;
}

function synthesizeFromJsonSchema(schema: Record<string, unknown> | undefined, depth = 0): unknown {
  if (!schema || depth > 5) return {};
  if (schema.example !== undefined) return schema.example;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return schema.enum[0];
  switch (schema.type) {
    case 'string':
      return schema.format === 'date-time' ? new Date().toISOString() : 'sample';
    case 'integer':
    case 'number':
      return 1;
    case 'boolean':
      return true;
    case 'array':
      return [synthesizeFromJsonSchema(schema.items as Record<string, unknown> | undefined, depth + 1)];
    case 'object':
    default: {
      const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(props)) {
        out[k] = synthesizeFromJsonSchema(v, depth + 1);
      }
      return out;
    }
  }
}

export function ingestOpenApiContent(options: {
  appId: string;
  specJson: string | OpenApiLikeDoc;
  baseUrl?: string;
}): RawCapture {
  let doc: OpenApiLikeDoc;
  try {
    doc =
      typeof options.specJson === 'string'
        ? (JSON.parse(options.specJson) as OpenApiLikeDoc)
        : options.specJson;
  } catch (err) {
    throw new TraceForgeError({
      code: ErrorCodes.CAPTURE_FAILED,
      message: 'Failed to parse OpenAPI/Swagger JSON document',
      recoverable: true,
      cause: err,
    });
  }

  const baseUrl =
    options.baseUrl ??
    doc.servers?.[0]?.url ??
    (doc.host ? `https://${doc.host}${doc.basePath ?? ''}` : 'http://localhost');

  const exchanges: RawHttpExchange[] = [];
  let idx = 0;

  for (const [pathKey, methodsObj] of Object.entries(doc.paths ?? {})) {
    for (const [rawMethod, op] of Object.entries(methodsObj)) {
      const parsedMethod = HttpMethodSchema.safeParse(rawMethod.toUpperCase());
      if (!parsedMethod.success) continue;
      const method: HttpMethod = parsedMethod.data;
      idx += 1;

      const samplePath = pathKey.replace(/\{([^}]+)\}/g, 'sample_$1');
      const fullUrl = new URL(samplePath, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`).toString();

      const reqBodyObj = op.requestBody as
        | { content?: { 'application/json'?: { schema?: Record<string, unknown> } } }
        | undefined;
      const reqSchema = reqBodyObj?.content?.['application/json']?.schema;
      const reqBodyJson = reqSchema ? synthesizeFromJsonSchema(reqSchema) : undefined;

      const responses = (op.responses ?? {}) as Record<
        string,
        { content?: { 'application/json'?: { schema?: Record<string, unknown> } } }
      >;
      const okResp = responses['200'] ?? responses['201'] ?? Object.values(responses)[0];
      const resSchema = okResp?.content?.['application/json']?.schema;
      const resBodyJson = resSchema ? synthesizeFromJsonSchema(resSchema) : { ok: true };
      const resBodyText = JSON.stringify(resBodyJson);

      exchanges.push({
        id: `openapi_${idx}`,
        timestamp: new Date().toISOString(),
        durationMs: 0,
        resourceType: 'xhr',
        actionContext: typeof op.summary === 'string' ? op.summary : undefined,
        request: {
          method,
          url: fullUrl,
          headers: reqBodyJson ? { 'content-type': 'application/json' } : {},
          query: {},
          bodyJson: reqBodyJson,
          bodyText: reqBodyJson ? JSON.stringify(reqBodyJson) : undefined,
          contentType: reqBodyJson ? 'application/json' : undefined,
        },
        response: {
          status: responses['201'] ? 201 : 200,
          statusText: 'OK',
          headers: { 'content-type': 'application/json' },
          bodyJson: resBodyJson,
          bodyText: resBodyText,
          contentType: 'application/json',
          byteLength: Buffer.byteLength(resBodyText),
        },
      });
    }
  }

  return RawCaptureSchema.parse({
    schemaVersion: '1.0',
    captureId: `cap_${crypto.randomBytes(6).toString('hex')}`,
    appId: options.appId,
    source: 'openapi',
    baseUrl,
    capturedAt: new Date().toISOString(),
    metadata: { openapiVersion: doc.openapi ?? doc.swagger ?? 'unknown' },
    exchanges,
  });
}

export function ingestOpenApiFile(options: {
  appId: string;
  filePath: string;
  baseUrl?: string;
}): RawCapture {
  const specJson = fs.readFileSync(options.filePath, 'utf8');
  return ingestOpenApiContent({ appId: options.appId, specJson, baseUrl: options.baseUrl });
}
