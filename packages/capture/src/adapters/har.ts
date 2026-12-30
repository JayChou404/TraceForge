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

interface HarNameValue {
  name: string;
  value: string;
}

interface HarEntry {
  startedDateTime?: string;
  time?: number;
  _resourceType?: string;
  request: {
    method: string;
    url: string;
    headers?: HarNameValue[];
    queryString?: HarNameValue[];
    postData?: { mimeType?: string; text?: string };
  };
  response: {
    status: number;
    statusText?: string;
    headers?: HarNameValue[];
    content?: { mimeType?: string; text?: string; encoding?: string; size?: number };
  };
}

interface HarDocument {
  log?: {
    creator?: { name?: string; version?: string };
    entries?: HarEntry[];
  };
}

function normalizeMethod(m: string): HttpMethod {
  const upper = m.toUpperCase();
  const parsed = HttpMethodSchema.safeParse(upper);
  return parsed.success ? parsed.data : 'GET';
}

function pairsToHeaderMap(pairs?: HarNameValue[]): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!pairs) return headers;
  for (const { name, value } of pairs) {
    if (!name || name.startsWith(':')) continue; // skip HTTP/2 pseudo-headers
    const existing = headers[name];
    if (existing !== undefined) {
      headers[name] = name.toLowerCase() === 'set-cookie' ? `${existing}\n${value}` : `${existing}, ${value}`;
    } else {
      headers[name] = value;
    }
  }
  return headers;
}

function tryParseJson(text?: string): unknown {
  if (!text) return undefined;
  const trimmed = text.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

export function ingestHarContent(options: {
  appId: string;
  harJson: string | HarDocument;
  baseUrl?: string;
  source?: 'har' | 'desktop-proxy';
}): RawCapture {
  let doc: HarDocument;
  try {
    doc = typeof options.harJson === 'string' ? (JSON.parse(options.harJson) as HarDocument) : options.harJson;
  } catch (err) {
    throw new TraceForgeError({
      code: ErrorCodes.CAPTURE_FAILED,
      message: 'Failed to parse HAR JSON content',
      recoverable: true,
      recoveryHints: ['Verify the file is a valid HAR 1.2 export from Chrome DevTools, Charles, Fiddler, or mitmproxy.'],
      cause: err,
    });
  }

  const entries = doc.log?.entries ?? [];
  let inferredBaseUrl = options.baseUrl;

  const exchanges: RawHttpExchange[] = entries.map((entry, index) => {
    const urlStr = entry.request.url;
    const query: Record<string, string> = {};
    try {
      const parsedUrl = new URL(urlStr);
      if (!inferredBaseUrl) {
        inferredBaseUrl = parsedUrl.origin;
      }
      for (const [k, v] of parsedUrl.searchParams.entries()) {
        query[k] = v;
      }
    } catch {
      // ignore invalid URL
    }
    for (const q of entry.request.queryString ?? []) {
      query[q.name] = q.value;
    }

    const reqBodyText = entry.request.postData?.text;
    let resBodyText = entry.response.content?.text;
    if (resBodyText && entry.response.content?.encoding === 'base64') {
      try {
        resBodyText = Buffer.from(resBodyText, 'base64').toString('utf8');
      } catch {
        // leave as-is
      }
    }

    return {
      id: `har_${index + 1}`,
      timestamp: entry.startedDateTime ?? new Date().toISOString(),
      durationMs: Math.max(0, Math.round(entry.time ?? 0)),
      resourceType: entry._resourceType ?? 'xhr',
      request: {
        method: normalizeMethod(entry.request.method),
        url: urlStr,
        headers: pairsToHeaderMap(entry.request.headers),
        query,
        bodyText: reqBodyText,
        bodyJson: tryParseJson(reqBodyText),
        contentType: entry.request.postData?.mimeType,
      },
      response: {
        status: entry.response.status,
        statusText: entry.response.statusText ?? '',
        headers: pairsToHeaderMap(entry.response.headers),
        bodyText: resBodyText,
        bodyJson: tryParseJson(resBodyText),
        contentType: entry.response.content?.mimeType,
        byteLength: entry.response.content?.size ?? (resBodyText ? Buffer.byteLength(resBodyText) : 0),
      },
    };
  });

  return RawCaptureSchema.parse({
    schemaVersion: '1.0',
    captureId: `cap_${crypto.randomBytes(6).toString('hex')}`,
    appId: options.appId,
    source: options.source ?? 'har',
    baseUrl: inferredBaseUrl ?? 'http://localhost',
    capturedAt: new Date().toISOString(),
    metadata: {
      harCreator: doc.log?.creator ?? null,
    },
    exchanges,
  });
}

export function ingestHarFile(options: {
  appId: string;
  filePath: string;
  baseUrl?: string;
  source?: 'har' | 'desktop-proxy';
}): RawCapture {
  const harJson = fs.readFileSync(options.filePath, 'utf8');
  return ingestHarContent({
    appId: options.appId,
    harJson,
    baseUrl: options.baseUrl,
    source: options.source,
  });
}
