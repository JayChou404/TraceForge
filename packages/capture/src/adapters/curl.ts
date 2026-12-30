import crypto from 'node:crypto';
import {
  ErrorCodes,
  type HttpMethod,
  HttpMethodSchema,
  type RawCapture,
  RawCaptureSchema,
  type RawHttpExchange,
  TraceForgeError,
} from '@traceforge/core';

function tokenizeShellCommand(cmd: string): string[] {
  // Normalize Unix (\) and Windows cmd (^) line continuations
  const normalized = cmd
    .replace(/\\\r?\n/g, ' ')
    .replace(/\^\r?\n/g, ' ')
    .trim();

  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escapeNext = false;

  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]!;
    if (escapeNext) {
      current += ch;
      escapeNext = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escapeNext = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function parseSingleCurl(command: string, index: number): RawHttpExchange {
  const tokens = tokenizeShellCommand(command);
  let method: HttpMethod | null = null;
  let url = '';
  const headers: Record<string, string> = {};
  const bodyParts: string[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (i === 0 && /^curl(\.exe)?$/i.test(tok)) continue;

    if (tok === '-X' || tok === '--request') {
      const next = tokens[++i]?.toUpperCase();
      const parsed = HttpMethodSchema.safeParse(next);
      if (parsed.success) method = parsed.data;
    } else if (tok === '-H' || tok === '--header') {
      const hdr = tokens[++i] ?? '';
      const sep = hdr.indexOf(':');
      if (sep > 0) {
        headers[hdr.slice(0, sep).trim()] = hdr.slice(sep + 1).trim();
      }
    } else if (tok === '-b' || tok === '--cookie') {
      const cookieVal = tokens[++i] ?? '';
      headers['Cookie'] = headers['Cookie'] ? `${headers['Cookie']}; ${cookieVal}` : cookieVal;
    } else if (
      tok === '-d' ||
      tok === '--data' ||
      tok === '--data-raw' ||
      tok === '--data-binary' ||
      tok === '--data-urlencode'
    ) {
      bodyParts.push(tokens[++i] ?? '');
    } else if (!tok.startsWith('-') && /^https?:\/\//i.test(tok)) {
      url = tok;
    }
  }

  if (!url) {
    throw new TraceForgeError({
      code: ErrorCodes.CAPTURE_FAILED,
      message: `No HTTP URL found in cURL command #${index + 1}`,
      recoverable: true,
      recoveryHints: ['Provide a valid cURL command containing an http:// or https:// URL.'],
    });
  }

  const bodyText = bodyParts.length > 0 ? bodyParts.join('&') : undefined;
  const resolvedMethod: HttpMethod = method ?? (bodyText !== undefined ? 'POST' : 'GET');
  let bodyJson: unknown;
  if (bodyText) {
    try {
      bodyJson = JSON.parse(bodyText);
    } catch {
      bodyJson = undefined;
    }
  }

  const query: Record<string, string> = {};
  try {
    const u = new URL(url);
    for (const [k, v] of u.searchParams.entries()) query[k] = v;
  } catch {
    // ignore
  }

  return {
    id: `curl_${index + 1}`,
    timestamp: new Date().toISOString(),
    durationMs: 0,
    resourceType: 'xhr',
    request: {
      method: resolvedMethod,
      url,
      headers,
      query,
      bodyText,
      bodyJson,
      contentType: headers['Content-Type'] ?? headers['content-type'],
    },
    response: {
      status: 200,
      statusText: 'OK (synthetic from cURL)',
      headers: { 'content-type': 'application/json' },
      bodyText: '{}',
      bodyJson: {},
      contentType: 'application/json',
      byteLength: 2,
    },
  };
}

export function ingestCurlCommands(options: {
  appId: string;
  commands: string[];
  baseUrl?: string;
}): RawCapture {
  const cleaned = options.commands.map((c) => c.trim()).filter(Boolean);
  if (cleaned.length === 0) {
    throw new TraceForgeError({
      code: ErrorCodes.CAPTURE_FAILED,
      message: 'No cURL commands provided to ingestCurlCommands',
      recoverable: true,
    });
  }

  const exchanges = cleaned.map((cmd, idx) => parseSingleCurl(cmd, idx));
  let baseUrl = options.baseUrl;
  if (!baseUrl) {
    try {
      baseUrl = new URL(exchanges[0]!.request.url).origin;
    } catch {
      baseUrl = 'http://localhost';
    }
  }

  return RawCaptureSchema.parse({
    schemaVersion: '1.0',
    captureId: `cap_${crypto.randomBytes(6).toString('hex')}`,
    appId: options.appId,
    source: 'curl',
    baseUrl,
    capturedAt: new Date().toISOString(),
    metadata: { commandCount: cleaned.length },
    exchanges,
  });
}
