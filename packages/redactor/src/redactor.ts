import crypto from 'node:crypto';
import {
  type AuthStrategyType,
  type AuthTopology,
  type RawCapture,
  type RawHttpExchange,
  type SanitizedTraceBundle,
  SanitizedTraceBundleSchema,
  type SecretKind,
  type SuspectedDynamicSigner,
} from '@traceforge/core';
import { isJwtString } from './jwt-inspector.js';
import { SecretPlaceholderRegistry } from './secret-registry.js';

export interface RedactOptions {
  customSecretPatterns?: Array<{ name: string; regex: RegExp }>;
  scrubPii?: boolean;
}

const SENSITIVE_KEY_PATTERNS: Array<{ pattern: RegExp; kind: SecretKind }> = [
  { pattern: /^(password|passwd|pwd|passphrase|oldpassword|newpassword)$/i, kind: 'password' },
  { pattern: /^(refresh_?token|refreshtoken)$/i, kind: 'refresh_token' },
  { pattern: /^(access_?token|accesstoken|id_?token|idtoken|jwt|token)$/i, kind: 'bearer_token' },
  { pattern: /^(csrf|xsrf|_csrf|csrf_?token|xsrf_?token)$/i, kind: 'csrf_token' },
  { pattern: /^(api_?key|apikey|secret|client_?secret|app_?secret|private_?key)$/i, kind: 'api_key' },
  { pattern: /^(signature|sign|hmac|x_?signature)$/i, kind: 'dynamic_signature' },
];

const SIGNATURE_HEADER_PATTERN = /(sig(nature)?|hmac|sign|digest)$/i;
const COMPANION_SIGNER_HEADERS = /-(timestamp|nonce|req-id|request-id|ts|time)$/i;
const CSRF_HEADER_PATTERN = /(csrf|xsrf)/i;
const API_KEY_HEADER_PATTERN = /(api[-_]?key|app[-_]?key|app[-_]?secret|x-auth-token|x-access-token)/i;

const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CN_PHONE_REGEX = /(?<!\d)1[3-9]\d{9}(?!\d)/g;
const CN_ID_REGEX = /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g;
const PRIVATE_KEY_REGEX = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

function normalizePath(urlStr: string): string {
  try {
    return new URL(urlStr).pathname;
  } catch {
    return urlStr;
  }
}

function classifyKey(key: string): SecretKind | null {
  for (const rule of SENSITIVE_KEY_PATTERNS) {
    if (rule.pattern.test(key)) return rule.kind;
  }
  return null;
}

function redactTextPii(
  text: string,
  registry: SecretPlaceholderRegistry,
  location: string,
  options: RedactOptions,
): string {
  let out = text;

  out = out.replace(PRIVATE_KEY_REGEX, (m) => registry.register(m, 'generic_secret', location));

  if (options.customSecretPatterns) {
    for (const custom of options.customSecretPatterns) {
      out = out.replace(custom.regex, (m) =>
        registry.register(m, 'generic_secret', location, { nameHint: custom.name }),
      );
    }
  }

  if (options.scrubPii !== false) {
    out = out.replace(EMAIL_REGEX, (m) => registry.register(m, 'pii_email', location));
    out = out.replace(CN_PHONE_REGEX, (m) => registry.register(m, 'pii_phone', location));
    out = out.replace(CN_ID_REGEX, (m) => registry.register(m, 'pii_id', location));
  }

  return out;
}

function redactJsonValue(
  value: unknown,
  registry: SecretPlaceholderRegistry,
  jsonPath: string,
  options: RedactOptions,
  keyName?: string,
): unknown {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    if (keyName) {
      const sensitiveKind = classifyKey(keyName);
      if (sensitiveKind) {
        return registry.register(value, sensitiveKind, jsonPath, { nameHint: keyName });
      }
    }
    if (isJwtString(value)) {
      return registry.register(value, 'bearer_jwt', jsonPath, { nameHint: keyName });
    }
    return redactTextPii(value, registry, jsonPath, options);
  }

  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      redactJsonValue(item, registry, `${jsonPath}[${idx}]`, options),
    );
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactJsonValue(v, registry, `${jsonPath}.${k}`, options, k);
    }
    return out;
  }

  return value;
}

function redactCookieHeader(
  rawCookie: string,
  registry: SecretPlaceholderRegistry,
  location: string,
): { redacted: string; cookieNames: string[] } {
  const cookieNames: string[] = [];
  const parts = rawCookie.split(';').map((part) => {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) return trimmed;
    const name = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    cookieNames.push(name);
    const kind: SecretKind = CSRF_HEADER_PATTERN.test(name) ? 'csrf_token' : 'cookie';
    const placeholder = registry.register(val, kind, `${location}[${name}]`, { nameHint: name });
    return `${name}=${placeholder}`;
  });
  return { redacted: parts.join('; '), cookieNames };
}

function redactSetCookieHeader(
  rawSetCookie: string,
  registry: SecretPlaceholderRegistry,
  location: string,
): { redacted: string; cookieName?: string; isCsrf: boolean } {
  const segments = rawSetCookie.split(';').map((s) => s.trim());
  const first = segments[0];
  if (!first) return { redacted: rawSetCookie, isCsrf: false };
  const eqIdx = first.indexOf('=');
  if (eqIdx <= 0) return { redacted: rawSetCookie, isCsrf: false };

  const name = first.slice(0, eqIdx).trim();
  const val = first.slice(eqIdx + 1).trim();
  const flags = segments.slice(1);
  const isCsrf = CSRF_HEADER_PATTERN.test(name);
  const kind: SecretKind = isCsrf ? 'csrf_token' : 'cookie';
  const placeholder = registry.register(val, kind, `${location}[${name}]`, {
    nameHint: name,
    cookieFlags: flags,
  });
  return {
    redacted: [`${name}=${placeholder}`, ...flags].join('; '),
    cookieName: name,
    isCsrf,
  };
}

/**
 * Mandatory Redact-First transformation: converts RawCapture -> SanitizedTraceBundle
 * while reconstructing the Auth Flow Topology Graph from typed secret linkages.
 */
export function redactCapture(
  rawCapture: RawCapture,
  options: RedactOptions = {},
): SanitizedTraceBundle {
  const registry = new SecretPlaceholderRegistry();

  const loginEndpoints = new Set<string>();
  const refreshEndpoints = new Set<string>();
  const sessionCookieNames = new Set<string>();
  const authHeaders = new Set<string>();
  const csrfTargetHeaders = new Set<string>();
  const csrfSourceCookies = new Set<string>();
  const csrfSourceJsonPaths = new Set<string>();
  const detectedStrategies = new Set<AuthStrategyType>();

  const signerHeaderHits = new Map<
    string,
    { companions: Set<string>; endpoints: Set<string> }
  >();

  const sanitizedExchanges: RawHttpExchange[] = rawCapture.exchanges.map((ex, idx) => {
    const pathname = normalizePath(ex.request.url);
    const exTag = `ex[${idx}] ${ex.request.method} ${pathname}`;

    const lowerReqHeaders = new Map<string, string>();
    for (const [k, v] of Object.entries(ex.request.headers)) {
      lowerReqHeaders.set(k.toLowerCase(), v);
    }

    // Detect companion signer headers on this request
    const companionHeadersHere = Object.keys(ex.request.headers).filter((h) =>
      COMPANION_SIGNER_HEADERS.test(h),
    );

    const redactedReqHeaders: Record<string, string> = {};
    for (const [rawKey, rawVal] of Object.entries(ex.request.headers)) {
      const k = rawKey.toLowerCase();
      const loc = `${exTag} req.header:${k}`;

      if (k === 'authorization') {
        authHeaders.add(rawKey);
        if (/^Bearer\s+/i.test(rawVal)) {
          const token = rawVal.replace(/^Bearer\s+/i, '').trim();
          const ph = registry.register(token, 'bearer_token', loc, { nameHint: 'authorization' });
          redactedReqHeaders[rawKey] = `Bearer ${ph}`;
          detectedStrategies.add('bearer-jwt');
        } else if (/^Basic\s+/i.test(rawVal)) {
          const token = rawVal.replace(/^Basic\s+/i, '').trim();
          const ph = registry.register(token, 'basic_auth', loc, { nameHint: 'authorization' });
          redactedReqHeaders[rawKey] = `Basic ${ph}`;
        } else {
          const ph = registry.register(rawVal, 'generic_secret', loc, { nameHint: rawKey });
          redactedReqHeaders[rawKey] = ph;
        }
      } else if (k === 'cookie') {
        const { redacted, cookieNames } = redactCookieHeader(rawVal, registry, loc);
        redactedReqHeaders[rawKey] = redacted;
        for (const cn of cookieNames) {
          if (CSRF_HEADER_PATTERN.test(cn)) {
            csrfSourceCookies.add(cn);
          } else {
            sessionCookieNames.add(cn);
          }
        }
        detectedStrategies.add('cookie-csrf');
      } else if (CSRF_HEADER_PATTERN.test(k)) {
        const ph = registry.register(rawVal, 'csrf_token', loc, { nameHint: rawKey });
        redactedReqHeaders[rawKey] = ph;
        csrfTargetHeaders.add(rawKey);
        authHeaders.add(rawKey);
        detectedStrategies.add('cookie-csrf');
      } else if (SIGNATURE_HEADER_PATTERN.test(k)) {
        const ph = registry.register(rawVal, 'dynamic_signature', loc, { nameHint: rawKey });
        redactedReqHeaders[rawKey] = ph;
        authHeaders.add(rawKey);
        detectedStrategies.add('custom-signer');
        const hit = signerHeaderHits.get(rawKey) ?? {
          companions: new Set<string>(),
          endpoints: new Set<string>(),
        };
        companionHeadersHere.forEach((c) => hit.companions.add(c));
        hit.endpoints.add(`${ex.request.method} ${pathname}`);
        signerHeaderHits.set(rawKey, hit);
      } else if (API_KEY_HEADER_PATTERN.test(k)) {
        const ph = registry.register(rawVal, 'api_key', loc, { nameHint: rawKey });
        redactedReqHeaders[rawKey] = ph;
        authHeaders.add(rawKey);
        detectedStrategies.add('api-key');
      } else {
        redactedReqHeaders[rawKey] = redactTextPii(rawVal, registry, loc, options);
      }
    }

    // Redact query params
    const redactedQuery: Record<string, string> = {};
    for (const [qk, qv] of Object.entries(ex.request.query)) {
      const kind = classifyKey(qk);
      if (kind) {
        redactedQuery[qk] = registry.register(qv, kind, `${exTag} req.query:${qk}`, {
          nameHint: qk,
        });
      } else {
        redactedQuery[qk] = redactTextPii(qv, registry, `${exTag} req.query:${qk}`, options);
      }
    }

    // Redact URL query string as well
    let redactedUrl = ex.request.url;
    try {
      const parsedUrl = new URL(ex.request.url);
      for (const [qk, qv] of parsedUrl.searchParams.entries()) {
        if (redactedQuery[qk] !== undefined && redactedQuery[qk] !== qv) {
          parsedUrl.searchParams.set(qk, redactedQuery[qk]!);
        }
      }
      redactedUrl = parsedUrl.toString();
    } catch {
      // Keep original if non-standard URL
    }

    // Redact request body
    let redactedReqBodyJson = ex.request.bodyJson;
    let redactedReqBodyText = ex.request.bodyText;
    if (redactedReqBodyJson !== undefined) {
      redactedReqBodyJson = redactJsonValue(
        redactedReqBodyJson,
        registry,
        `${exTag} req.body:$`,
        options,
      );
      redactedReqBodyText = JSON.stringify(redactedReqBodyJson);
    } else if (redactedReqBodyText !== undefined) {
      try {
        const parsed = JSON.parse(redactedReqBodyText);
        const clean = redactJsonValue(parsed, registry, `${exTag} req.body:$`, options);
        redactedReqBodyJson = clean;
        redactedReqBodyText = JSON.stringify(clean);
      } catch {
        redactedReqBodyText = redactTextPii(
          redactedReqBodyText,
          registry,
          `${exTag} req.body`,
          options,
        );
      }
    }

    // Redact response headers
    const redactedResHeaders: Record<string, string> = {};
    let issuedCookie = false;
    for (const [rawKey, rawVal] of Object.entries(ex.response.headers)) {
      const k = rawKey.toLowerCase();
      const loc = `${exTag} res.header:${k}`;
      if (k === 'set-cookie') {
        issuedCookie = true;
        // Multiple set-cookie headers may be joined by '\n'
        const lines = rawVal.split(/\r?\n/).filter(Boolean);
        const redactedLines = lines.map((line) => {
          const r = redactSetCookieHeader(line, registry, loc);
          if (r.cookieName) {
            if (r.isCsrf) csrfSourceCookies.add(r.cookieName);
            else sessionCookieNames.add(r.cookieName);
          }
          return r.redacted;
        });
        redactedResHeaders[rawKey] = redactedLines.join('\n');
      } else if (CSRF_HEADER_PATTERN.test(k)) {
        redactedResHeaders[rawKey] = registry.register(rawVal, 'csrf_token', loc, {
          nameHint: rawKey,
        });
      } else {
        redactedResHeaders[rawKey] = redactTextPii(rawVal, registry, loc, options);
      }
    }

    // Redact response body
    let redactedResBodyJson = ex.response.bodyJson;
    let redactedResBodyText = ex.response.bodyText;
    let issuedTokenInBody = false;
    if (redactedResBodyJson !== undefined) {
      if (
        typeof redactedResBodyJson === 'object' &&
        redactedResBodyJson !== null &&
        ('accessToken' in redactedResBodyJson ||
          'access_token' in redactedResBodyJson ||
          'token' in redactedResBodyJson)
      ) {
        issuedTokenInBody = true;
      }
      if (
        typeof redactedResBodyJson === 'object' &&
        redactedResBodyJson !== null &&
        ('csrfToken' in redactedResBodyJson || 'csrf_token' in redactedResBodyJson)
      ) {
        csrfSourceJsonPaths.add(`${pathname} -> $.csrfToken`);
      }
      redactedResBodyJson = redactJsonValue(
        redactedResBodyJson,
        registry,
        `${exTag} res.body:$`,
        options,
      );
      redactedResBodyText = JSON.stringify(redactedResBodyJson);
    } else if (redactedResBodyText !== undefined) {
      try {
        const parsed = JSON.parse(redactedResBodyText);
        if (
          typeof parsed === 'object' &&
          parsed !== null &&
          ('accessToken' in parsed || 'access_token' in parsed || 'token' in parsed)
        ) {
          issuedTokenInBody = true;
        }
        if (
          typeof parsed === 'object' &&
          parsed !== null &&
          ('csrfToken' in parsed || 'csrf_token' in parsed)
        ) {
          csrfSourceJsonPaths.add(`${pathname} -> $.csrfToken`);
        }
        const clean = redactJsonValue(parsed, registry, `${exTag} res.body:$`, options);
        redactedResBodyJson = clean;
        redactedResBodyText = JSON.stringify(clean);
      } catch {
        redactedResBodyText = redactTextPii(
          redactedResBodyText,
          registry,
          `${exTag} res.body`,
          options,
        );
      }
    }

    // Classify login / refresh endpoints from topology signals
    const lowerPath = pathname.toLowerCase();
    if (
      /\/(login|signin|sign-in|authenticate|session|oauth\/token)/.test(lowerPath) ||
      (ex.request.method === 'POST' && (issuedCookie || issuedTokenInBody) && /auth/.test(lowerPath) && !/refresh/.test(lowerPath))
    ) {
      loginEndpoints.add(`${ex.request.method} ${pathname}`);
    }
    if (/\/(refresh|token\/refresh|renew)/.test(lowerPath) && (issuedTokenInBody || issuedCookie)) {
      refreshEndpoints.add(`${ex.request.method} ${pathname}`);
    }

    return {
      ...ex,
      request: {
        ...ex.request,
        url: redactedUrl,
        headers: redactedReqHeaders,
        query: redactedQuery,
        bodyJson: redactedReqBodyJson,
        bodyText: redactedReqBodyText,
      },
      response: {
        ...ex.response,
        headers: redactedResHeaders,
        bodyJson: redactedResBodyJson,
        bodyText: redactedResBodyText,
      },
    };
  });

  // Build suspected dynamic signers list
  const suspectedDynamicSigners: SuspectedDynamicSigner[] = [];
  for (const [headerName, hit] of signerHeaderHits.entries()) {
    const companions = [...hit.companions];
    suspectedDynamicSigners.push({
      signatureHeader: headerName,
      companionHeaders: companions,
      observedEndpoints: [...hit.endpoints],
      confidence: companions.length > 0 ? 'high' : 'medium',
      rationale:
        companions.length > 0
          ? `Observed signature header "${headerName}" alongside anti-replay companion headers (${companions.join(', ')}). Implement a CustomSignerHook in auth.ts.`
          : `Observed signature-like header "${headerName}". Inspect frontend JS bundle to determine signing algorithm and implement a CustomSignerHook.`,
    });
  }

  // Build CSRF bindings
  const csrfBindings: AuthTopology['csrfBindings'] = [];
  for (const targetHeader of csrfTargetHeaders) {
    csrfBindings.push({
      sourceCookie: [...csrfSourceCookies][0],
      sourceJsonPath: [...csrfSourceJsonPaths][0],
      targetHeader,
    });
  }

  if (detectedStrategies.size === 0) {
    detectedStrategies.add('none');
  }

  // Pass 2: Global cross-exchange secret sweep (eliminates secrets that appeared
  // in earlier HTML/JS/text exchanges before being identified in later API requests)
  const rawPairs = registry.getRawValuePlaceholderPairs();
  const sweepText = (input?: string): string | undefined => {
    if (!input || rawPairs.length === 0) return input;
    let out = input;
    for (const [raw, placeholder] of rawPairs) {
      if (out.includes(raw)) {
        out = out.split(raw).join(placeholder);
      }
    }
    return out;
  };
  const sweepJson = (val: unknown): unknown => {
    if (typeof val === 'string') return sweepText(val);
    if (Array.isArray(val)) return val.map(sweepJson);
    if (val && typeof val === 'object') {
      const next: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        next[k] = sweepJson(v);
      }
      return next;
    }
    return val;
  };

  const fullySweptExchanges: RawHttpExchange[] = sanitizedExchanges.map((ex) => ({
    ...ex,
    request: {
      ...ex.request,
      url: sweepText(ex.request.url) ?? ex.request.url,
      headers: Object.fromEntries(
        Object.entries(ex.request.headers).map(([k, v]) => [k, sweepText(v) ?? v]),
      ),
      bodyText: sweepText(ex.request.bodyText),
      bodyJson: ex.request.bodyJson !== undefined ? sweepJson(ex.request.bodyJson) : undefined,
    },
    response: {
      ...ex.response,
      headers: Object.fromEntries(
        Object.entries(ex.response.headers).map(([k, v]) => [k, sweepText(v) ?? v]),
      ),
      bodyText: sweepText(ex.response.bodyText),
      bodyJson: ex.response.bodyJson !== undefined ? sweepJson(ex.response.bodyJson) : undefined,
    },
  }));

  const bundle: SanitizedTraceBundle = {
    schemaVersion: '1.0',
    bundleId: `bundle_${crypto.randomBytes(6).toString('hex')}`,
    sourceCaptureId: rawCapture.captureId,
    appId: rawCapture.appId,
    baseUrl: rawCapture.baseUrl,
    redactedAt: new Date().toISOString(),
    redactionSummary: {
      totalExchanges: fullySweptExchanges.length,
      totalReplacements: registry.totalReplacements,
      secretsByKind: registry.getCountsByKind(),
    },
    secretRefs: registry.getAllRefs(),
    authTopology: {
      detectedStrategies: [...detectedStrategies],
      loginEndpoints: [...loginEndpoints],
      refreshEndpoints: [...refreshEndpoints],
      csrfBindings,
      sessionCookieNames: [...sessionCookieNames],
      authHeaders: [...authHeaders],
      suspectedDynamicSigners,
    },
    exchanges: fullySweptExchanges,
  };

  return SanitizedTraceBundleSchema.parse(bundle);
}

/**
 * Redacts arbitrary tool arguments before writing them to Audit Logs or Approval Tickets.
 */
export function redactObjectForAudit(input: Record<string, unknown>): Record<string, unknown> {
  const registry = new SecretPlaceholderRegistry();
  return redactJsonValue(input, registry, 'args', { scrubPii: false }) as Record<string, unknown>;
}

/**
 * Static scanner used by L0 Verifier and Architecture Fitness Tests to ensure no
 * raw JWTs, private keys, or live auth headers are checked into connector code or fixtures.
 */
export function scanTextForRawSecrets(content: string): Array<{ kind: string; excerpt: string }> {
  const findings: Array<{ kind: string; excerpt: string }> = [];

  if (PRIVATE_KEY_REGEX.test(content)) {
    findings.push({ kind: 'private_key', excerpt: '-----BEGIN ... PRIVATE KEY-----' });
  }

  // Raw JWT tokens (not placeholders like {{SECRET:...}})
  const jwtMatches = content.match(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g);
  if (jwtMatches) {
    for (const m of jwtMatches.slice(0, 5)) {
      findings.push({ kind: 'raw_jwt', excerpt: `${m.slice(0, 20)}...` });
    }
  }

  // Raw Bearer token headers (excluding placeholders)
  const bearerMatches = content.match(/Bearer\s+(?!\{\{SECRET:)[A-Za-z0-9._~+/=-]{20,}/g);
  if (bearerMatches) {
    for (const m of bearerMatches.slice(0, 5)) {
      findings.push({ kind: 'raw_bearer', excerpt: `${m.slice(0, 24)}...` });
    }
  }

  return findings;
}
