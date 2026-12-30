import crypto from 'node:crypto';
import {
  type AuthStrategyType,
  ErrorCodes,
  type IdentityScope,
  TraceForgeError,
} from '@traceforge/core';
import type { CredentialRecord } from '@traceforge/storage';
import type {
  AuthExecutionContext,
  AuthHealthCheckResult,
  AuthStrategy,
  CustomSignerHook,
  OutboundRequest,
  UpstreamResponse,
} from './types.js';

/**
 * Resolves a credential strictly honoring identity scope isolation.
 * In `per-user` mode, cross-user fallback to `"default"` is strictly forbidden.
 */
export async function resolveScopedCredential(
  ctx: AuthExecutionContext,
): Promise<CredentialRecord | null> {
  const allowedModes = ctx.authConfig.identityModes;
  if (!allowedModes.includes(ctx.identityScope)) {
    throw new TraceForgeError({
      code: ErrorCodes.IDENTITY_SCOPE_VIOLATION,
      message: `Connector "${ctx.connectorId}" does not allow identity scope "${ctx.identityScope}". Allowed: ${allowedModes.join(', ')}`,
      recoverable: true,
      recoveryHints: [`Use one of the declared identityModes: ${allowedModes.join(', ')}.`],
    });
  }

  if (ctx.identityScope === 'per-user') {
    if (!ctx.subjectId || ctx.subjectId === 'default' || ctx.subjectId === 'anonymous') {
      throw new TraceForgeError({
        code: ErrorCodes.IDENTITY_SCOPE_VIOLATION,
        message: `Connector "${ctx.connectorId}" requires an explicit end-user subjectId for per-user identity isolation.`,
        recoverable: true,
        recoveryHints: [
          'Pass caller subjectId (e.g. X-TraceForge-Subject header or --subject <userId>).',
        ],
      });
    }
  }

  return ctx.vault.getCredential({
    connectorId: ctx.connectorId,
    scope: ctx.identityScope,
    subjectId: ctx.subjectId,
  });
}

function parseJwtExpSeconds(token: string): number | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as {
      exp?: number;
    };
    return typeof payload.exp === 'number' ? payload.exp : null;
  } catch {
    return null;
  }
}

function parseCookieHeaderMap(cookieStr?: string): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieStr) return map;
  for (const part of cookieStr.split(';')) {
    const trimmed = part.trim();
    const idx = trimmed.indexOf('=');
    if (idx > 0) {
      map[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
    }
  }
  return map;
}

function serializeCookieMap(map: Record<string, string>): string {
  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

function extractCookiesFromSetCookieHeader(setCookieHeader?: string): Record<string, string> {
  const map: Record<string, string> = {};
  if (!setCookieHeader) return map;
  for (const line of setCookieHeader.split(/\r?\n/)) {
    const first = line.split(';')[0]?.trim();
    if (!first) continue;
    const eq = first.indexOf('=');
    if (eq > 0) {
      map[first.slice(0, eq).trim()] = first.slice(eq + 1).trim();
    }
  }
  return map;
}

/**
 * Built-in helper to create a standard HMAC-SHA256 CustomSignerHook.
 */
export function createHmacSha256Signer(options: {
  name?: string;
  signatureHeader: string;
  timestampHeader?: string;
  nonceHeader?: string;
  secretKeyName?: string;
  buildCanonicalString?: (params: {
    method: string;
    path: string;
    timestamp: string;
    nonce: string;
    bodySha256: string;
  }) => string;
}): CustomSignerHook {
  const tsHeader = options.timestampHeader ?? 'X-Corp-Timestamp';
  const nonceHeader = options.nonceHeader ?? 'X-Corp-Nonce';
  const secretKeyName = options.secretKeyName ?? 'hmacSecret';

  return {
    name: options.name ?? 'hmac-sha256-signer',
    sign(request, secrets) {
      const hmacSecret = secrets[secretKeyName];
      if (!hmacSecret) {
        throw new TraceForgeError({
          code: ErrorCodes.SIGNER_FAILED,
          message: `Missing "${secretKeyName}" in vault credentials required by CustomSignerHook "${options.name ?? 'hmac-sha256-signer'}"`,
          recoverable: true,
          recoveryHints: [`Store "${secretKeyName}" in the connector vault credential.`],
        });
      }
      const timestamp = String(Math.floor(Date.now() / 1000));
      const nonce = crypto.randomBytes(8).toString('hex');
      const bodySha256 = crypto
        .createHash('sha256')
        .update(request.bodyText ?? '')
        .digest('hex');

      const canonical = options.buildCanonicalString
        ? options.buildCanonicalString({
            method: request.method,
            path: request.path,
            timestamp,
            nonce,
            bodySha256,
          })
        : `${request.method}:${request.path}:${timestamp}:${nonce}:${bodySha256}`;

      const signature = crypto
        .createHmac('sha256', hmacSecret)
        .update(canonical)
        .digest('hex');

      return {
        [tsHeader]: timestamp,
        [nonceHeader]: nonce,
        [options.signatureHeader]: signature,
      };
    },
  };
}

/**
 * Single-flight concurrency lock keyed by `(connectorId, scope, subjectId)` to prevent
 * concurrent 401 token refresh stampedes when multiple Agent tool calls run in parallel.
 */
class SingleFlightLock {
  private readonly inflight = new Map<string, Promise<CredentialRecord | null>>();

  run(key: string, fn: () => Promise<CredentialRecord | null>): Promise<CredentialRecord | null> {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const promise = fn().finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, promise);
    return promise;
  }
}

const noneStrategy: AuthStrategy = {
  type: 'none',
  async applyAuth(req) {
    return req;
  },
};

const apiKeyStrategy: AuthStrategy = {
  type: 'api-key',
  async applyAuth(req, cred, ctx) {
    const apiKey = cred?.payload.secrets.apiKey;
    if (!apiKey) {
      throw new TraceForgeError({
        code: ErrorCodes.CREDENTIAL_NOT_FOUND,
        message: `Missing apiKey secret for connector "${ctx.connectorId}"`,
        recoverable: true,
        recoveryHints: [`Set credential via: traceforge auth set ${ctx.connectorId} --strategy api-key --secret apiKey=...`],
      });
    }
    const headerName = ctx.authConfig.apiKeyHeaderName ?? 'X-API-Key';
    return { ...req, headers: { ...req.headers, [headerName]: apiKey } };
  },
};

const bearerJwtStrategy: AuthStrategy = {
  type: 'bearer-jwt',
  async applyAuth(req, cred, ctx) {
    let activeCred = cred;
    if (!activeCred) {
      throw new TraceForgeError({
        code: ErrorCodes.CREDENTIAL_NOT_FOUND,
        message: `No credentials stored for connector "${ctx.connectorId}" (${ctx.identityScope}/${ctx.subjectId})`,
        recoverable: true,
        recoveryHints: [`Run: traceforge auth set ${ctx.connectorId} ...`],
      });
    }

    let token = activeCred.payload.secrets.accessToken;
    if (token) {
      const exp = parseJwtExpSeconds(token);
      if (exp !== null && exp * 1000 <= Date.now() + 10_000 && this.refresh) {
        const refreshed = await this.refresh(activeCred, ctx);
        if (refreshed?.payload.secrets.accessToken) {
          activeCred = refreshed;
          token = refreshed.payload.secrets.accessToken;
        }
      }
    } else if (this.refresh) {
      const refreshed = await this.refresh(activeCred, ctx);
      if (refreshed?.payload.secrets.accessToken) {
        activeCred = refreshed;
        token = refreshed.payload.secrets.accessToken;
      }
    }

    if (!token) {
      throw new TraceForgeError({
        code: ErrorCodes.AUTH_EXPIRED,
        message: `No valid accessToken available for connector "${ctx.connectorId}"`,
        recoverable: true,
        recoveryHints: ['Provide accessToken or refreshToken/username+password in vault credentials.'],
      });
    }

    return {
      ...req,
      headers: {
        ...req.headers,
        Authorization: `Bearer ${token}`,
      },
    };
  },

  async refresh(cred, ctx) {
    const baseUrl = (ctx.overrideBaseUrl ?? ctx.baseUrl).replace(/\/$/, '');
    const secrets = { ...cred.payload.secrets };

    // 1. Try refresh endpoint with refreshToken
    if (ctx.authConfig.refreshPath && secrets.refreshToken) {
      const refreshUrl = `${baseUrl}${ctx.authConfig.refreshPath}`;
      const res = await ctx.transport.send({
        method: 'POST',
        url: refreshUrl,
        path: ctx.authConfig.refreshPath,
        headers: {
          'content-type': 'application/json',
          ...(secrets.cookies ? { Cookie: secrets.cookies } : {}),
        },
        bodyText: JSON.stringify({ refreshToken: secrets.refreshToken }),
      });

      if (res.status >= 200 && res.status < 300 && res.bodyJson && typeof res.bodyJson === 'object') {
        const body = res.bodyJson as Record<string, unknown>;
        const newAccess =
          (typeof body.accessToken === 'string' && body.accessToken) ||
          (typeof body.access_token === 'string' && body.access_token) ||
          (typeof body.token === 'string' && body.token);
        const newRefresh =
          (typeof body.refreshToken === 'string' && body.refreshToken) ||
          (typeof body.refresh_token === 'string' && body.refresh_token);

        if (newAccess) {
          secrets.accessToken = newAccess;
          if (newRefresh) secrets.refreshToken = newRefresh;
          const setCookies = extractCookiesFromSetCookieHeader(res.headers['set-cookie']);
          if (Object.keys(setCookies).length > 0) {
            const merged = { ...parseCookieHeaderMap(secrets.cookies), ...setCookies };
            secrets.cookies = serializeCookieMap(merged);
            const csrfName = ctx.authConfig.csrfCookieName;
            if (csrfName && merged[csrfName]) secrets.csrfToken = merged[csrfName]!;
          }
          const exp = parseJwtExpSeconds(newAccess);
          const expiresAt = exp ? new Date(exp * 1000).toISOString() : undefined;

          await ctx.vault.putCredential(
            { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
            { ...cred.payload, secrets, expiresAt },
          );
          return ctx.vault.getCredential({
            connectorId: ctx.connectorId,
            scope: ctx.identityScope,
            subjectId: ctx.subjectId,
          });
        }
      }
    }

    // 2. Fallback to credential login if loginPath + username/password exist
    if (ctx.authConfig.loginPath && secrets.username && secrets.password) {
      return performLoginRefresh(cred, ctx);
    }

    await ctx.vault.updateHealth(
      { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
      'expired',
      'JWT refresh failed and no login fallback succeeded.',
    );
    return null;
  },
};

async function performLoginRefresh(
  cred: CredentialRecord,
  ctx: AuthExecutionContext,
): Promise<CredentialRecord | null> {
  const baseUrl = (ctx.overrideBaseUrl ?? ctx.baseUrl).replace(/\/$/, '');
  const loginPath = ctx.authConfig.loginPath;
  if (!loginPath) return null;

  const secrets = { ...cred.payload.secrets };
  const res = await ctx.transport.send({
    method: 'POST',
    url: `${baseUrl}${loginPath}`,
    path: loginPath,
    headers: { 'content-type': 'application/json' },
    bodyText: JSON.stringify({
      username: secrets.username,
      password: secrets.password,
    }),
  });

  if (res.status < 200 || res.status >= 300) {
    return null;
  }

  const setCookies = extractCookiesFromSetCookieHeader(res.headers['set-cookie']);
  if (Object.keys(setCookies).length > 0) {
    const merged = { ...parseCookieHeaderMap(secrets.cookies), ...setCookies };
    secrets.cookies = serializeCookieMap(merged);
    const csrfCookieName = ctx.authConfig.csrfCookieName;
    if (csrfCookieName && merged[csrfCookieName]) {
      secrets.csrfToken = merged[csrfCookieName]!;
    }
  }

  let expiresAt = cred.payload.expiresAt;
  if (res.bodyJson && typeof res.bodyJson === 'object') {
    const body = res.bodyJson as Record<string, unknown>;
    if (typeof body.accessToken === 'string') secrets.accessToken = body.accessToken;
    if (typeof body.access_token === 'string') secrets.accessToken = body.access_token;
    if (typeof body.refreshToken === 'string') secrets.refreshToken = body.refreshToken;
    if (typeof body.refresh_token === 'string') secrets.refreshToken = body.refresh_token;
    if (typeof body.csrfToken === 'string') secrets.csrfToken = body.csrfToken;
    if (secrets.accessToken) {
      const exp = parseJwtExpSeconds(secrets.accessToken);
      if (exp) expiresAt = new Date(exp * 1000).toISOString();
    }
  }

  await ctx.vault.putCredential(
    { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
    { ...cred.payload, secrets, expiresAt },
  );
  return ctx.vault.getCredential({
    connectorId: ctx.connectorId,
    scope: ctx.identityScope,
    subjectId: ctx.subjectId,
  });
}

const cookieCsrfStrategy: AuthStrategy = {
  type: 'cookie-csrf',
  async applyAuth(req, cred, ctx) {
    let activeCred = cred;
    if (!activeCred) {
      throw new TraceForgeError({
        code: ErrorCodes.CREDENTIAL_NOT_FOUND,
        message: `No cookie/session credentials found for connector "${ctx.connectorId}"`,
        recoverable: true,
        recoveryHints: [`Configure credentials via: traceforge auth set ${ctx.connectorId} ...`],
      });
    }

    if (!activeCred.payload.secrets.cookies && activeCred.payload.secrets.username && activeCred.payload.secrets.password) {
      const loggedIn = await performLoginRefresh(activeCred, ctx);
      if (loggedIn) activeCred = loggedIn;
    }

    const headers = { ...req.headers };
    const cookies = activeCred.payload.secrets.cookies;
    if (cookies) {
      headers['Cookie'] = cookies;
    }

    const csrfHeaderName = ctx.authConfig.csrfHeaderName ?? 'X-CSRF-Token';
    let csrfToken = activeCred.payload.secrets.csrfToken;
    if (!csrfToken && cookies && ctx.authConfig.csrfCookieName) {
      csrfToken = parseCookieHeaderMap(cookies)[ctx.authConfig.csrfCookieName];
    }
    if (csrfToken && req.method !== 'GET' && req.method !== 'HEAD') {
      headers[csrfHeaderName] = csrfToken;
    }

    return { ...req, headers };
  },
  async refresh(cred, ctx) {
    return performLoginRefresh(cred, ctx);
  },
};

const oauth2OidcStrategy: AuthStrategy = {
  type: 'oauth2-oidc',
  async applyAuth(req, cred, ctx) {
    return bearerJwtStrategy.applyAuth(req, cred, ctx);
  },
  async refresh(cred, ctx) {
    const secrets = { ...cred.payload.secrets };
    const tokenEndpoint =
      (cred.payload.metadata?.tokenUrl as string | undefined) ??
      (ctx.authConfig.refreshPath
        ? `${(ctx.overrideBaseUrl ?? ctx.baseUrl).replace(/\/$/, '')}${ctx.authConfig.refreshPath}`
        : undefined);
    if (!tokenEndpoint) return null;

    const form = new URLSearchParams();
    if (secrets.refreshToken) {
      form.set('grant_type', 'refresh_token');
      form.set('refresh_token', secrets.refreshToken);
    } else if (secrets.clientId && secrets.clientSecret) {
      form.set('grant_type', 'client_credentials');
    } else {
      return null;
    }
    if (secrets.clientId) form.set('client_id', secrets.clientId);
    if (secrets.clientSecret) form.set('client_secret', secrets.clientSecret);

    const res = await ctx.transport.send({
      method: 'POST',
      url: tokenEndpoint,
      path: new URL(tokenEndpoint).pathname,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      bodyText: form.toString(),
    });
    if (res.status < 200 || res.status >= 300 || !res.bodyJson || typeof res.bodyJson !== 'object') {
      return null;
    }
    const body = res.bodyJson as Record<string, unknown>;
    if (typeof body.access_token !== 'string') return null;
    secrets.accessToken = body.access_token;
    if (typeof body.refresh_token === 'string') secrets.refreshToken = body.refresh_token;
    const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : undefined;
    const expiresAt = expiresIn ? new Date(Date.now() + expiresIn * 1000).toISOString() : undefined;

    await ctx.vault.putCredential(
      { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
      { ...cred.payload, secrets, expiresAt },
    );
    return ctx.vault.getCredential({
      connectorId: ctx.connectorId,
      scope: ctx.identityScope,
      subjectId: ctx.subjectId,
    });
  },
};

const browserSessionMfaStrategy: AuthStrategy = {
  type: 'browser-session-mfa',
  async applyAuth(req, cred, ctx) {
    if (!cred) {
      throw new TraceForgeError({
        code: ErrorCodes.MFA_REAUTH_REQUIRED,
        message: `Browser MFA session not initialized for "${ctx.connectorId}".`,
        recoverable: true,
        recoveryHints: [
          `Run interactive MFA bootstrap: traceforge auth mfa-bootstrap ${ctx.connectorId} --url ${ctx.baseUrl}`,
        ],
      });
    }

    let cookieStr = cred.payload.secrets.cookies;
    if (!cookieStr && cred.payload.secrets.storageStateJson) {
      try {
        const state = JSON.parse(cred.payload.secrets.storageStateJson) as {
          cookies?: Array<{ name: string; value: string }>;
        };
        if (Array.isArray(state.cookies)) {
          cookieStr = state.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
        }
      } catch {
        // ignore invalid json
      }
    }

    if (!cookieStr) {
      throw new TraceForgeError({
        code: ErrorCodes.MFA_REAUTH_REQUIRED,
        message: `MFA browser session cookies missing or expired for "${ctx.connectorId}".`,
        recoverable: true,
        recoveryHints: [
          `Re-authenticate via browser MFA bootstrap or Web Console -> Vault & Auth -> Re-authenticate.`,
        ],
      });
    }

    const headers: Record<string, string> = { ...req.headers, Cookie: cookieStr };
    const csrfCookieName = ctx.authConfig.csrfCookieName;
    if (csrfCookieName && req.method !== 'GET' && req.method !== 'HEAD') {
      const csrfVal = parseCookieHeaderMap(cookieStr)[csrfCookieName];
      if (csrfVal) headers[ctx.authConfig.csrfHeaderName ?? 'X-CSRF-Token'] = csrfVal;
    }
    return { ...req, headers };
  },
  async refresh(cred, ctx) {
    // Semi-automatic MFA loop: mark credential as needing human MFA re-scan rather than failing silently
    await ctx.vault.updateHealth(
      { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
      'mfa_required',
      `MFA browser session expired. Human QR/MFA re-authentication required via "traceforge auth mfa-bootstrap ${ctx.connectorId}".`,
    );
    return null;
  },
};

const customSignerStrategy: AuthStrategy = {
  type: 'custom-signer',
  async applyAuth(req, cred, ctx) {
    if (!ctx.customSigner) return req;
    const extraHeaders = await ctx.customSigner.sign(req, cred?.payload.secrets ?? {}, ctx);
    return {
      ...req,
      headers: {
        ...req.headers,
        ...extraHeaders,
      },
    };
  },
};

const builtInStrategies = new Map<AuthStrategyType, AuthStrategy>([
  ['none', noneStrategy],
  ['api-key', apiKeyStrategy],
  ['bearer-jwt', bearerJwtStrategy],
  ['cookie-csrf', cookieCsrfStrategy],
  ['oauth2-oidc', oauth2OidcStrategy],
  ['browser-session-mfa', browserSessionMfaStrategy],
  ['custom-signer', customSignerStrategy],
]);

export function registerAuthStrategy(strategy: AuthStrategy): void {
  builtInStrategies.set(strategy.type, strategy);
}

export class CompositeAuthRuntime {
  private readonly singleFlight = new SingleFlightLock();

  /**
   * Executes an outbound HTTP request with all configured auth strategies applied
   * (always running custom-signer LAST), and automatically performs a single-flight
   * credential refresh + 1 retry upon 401/403 authentication failure.
   */
  async executeWithAuth(
    request: OutboundRequest,
    ctx: AuthExecutionContext,
    options?: { skipAuth?: boolean; requireCustomSigner?: boolean },
  ): Promise<UpstreamResponse> {
    if (options?.skipAuth || (ctx.authConfig.strategies.length === 1 && ctx.authConfig.strategies[0] === 'none')) {
      return ctx.transport.send(request);
    }

    const orderedTypes = this.orderStrategies(
      ctx.authConfig.strategies,
      options?.requireCustomSigner,
    );

    const cred = await resolveScopedCredential(ctx);
    const prepared = await this.applyChain(request, cred, ctx, orderedTypes);
    const firstRes = await ctx.transport.send(prepared);

    if (firstRes.status !== 401 && firstRes.status !== 403) {
      return firstRes;
    }

    // Attempt single-flight refresh and retry once
    const lockKey = `${ctx.connectorId}:${ctx.identityScope}:${ctx.subjectId}`;
    const refreshedCred = await this.singleFlight.run(lockKey, async () => {
      const latestCred = await resolveScopedCredential(ctx);
      if (!latestCred) return null;
      for (const stType of orderedTypes) {
        const strat = builtInStrategies.get(stType);
        if (strat?.refresh) {
          const updated = await strat.refresh(latestCred, ctx);
          if (updated) return updated;
        }
      }
      return null;
    });

    if (!refreshedCred) {
      if (ctx.authConfig.strategies.includes('browser-session-mfa')) {
        throw new TraceForgeError({
          code: ErrorCodes.MFA_REAUTH_REQUIRED,
          message: `Session rejected (${firstRes.status}) for "${ctx.connectorId}". Human MFA re-authentication required.`,
          recoverable: true,
          recoveryHints: [
            `Run: traceforge auth mfa-bootstrap ${ctx.connectorId} --url ${ctx.baseUrl}`,
          ],
        });
      }
      return firstRes;
    }

    const retriedReq = await this.applyChain(request, refreshedCred, ctx, orderedTypes);
    return ctx.transport.send(retriedReq);
  }

  async checkHealth(ctx: AuthExecutionContext): Promise<AuthHealthCheckResult> {
    const checkedAt = new Date().toISOString();
    const cred = await resolveScopedCredential(ctx);

    if (!cred && !ctx.authConfig.strategies.includes('none')) {
      return {
        connectorId: ctx.connectorId,
        scope: ctx.identityScope,
        subjectId: ctx.subjectId,
        status: 'unknown',
        message: 'No credentials configured in vault for this identity scope.',
        checkedAt,
        mfaReauthHint: ctx.authConfig.mfaSupported
          ? `Run: traceforge auth mfa-bootstrap ${ctx.connectorId} --url ${ctx.baseUrl}`
          : undefined,
      };
    }

    const healthPath = ctx.authConfig.healthCheckPath;
    if (!healthPath) {
      const status = cred?.health ?? 'healthy';
      return {
        connectorId: ctx.connectorId,
        scope: ctx.identityScope,
        subjectId: ctx.subjectId,
        status,
        message: cred ? `Credential present (${cred.payload.strategy}); no healthCheckPath configured.` : 'No auth required.',
        checkedAt,
        expiresAt: cred?.payload.expiresAt,
      };
    }

    const baseUrl = (ctx.overrideBaseUrl ?? ctx.baseUrl).replace(/\/$/, '');
    try {
      const res = await this.executeWithAuth(
        {
          method: 'GET',
          url: `${baseUrl}${healthPath}`,
          path: healthPath,
          headers: {},
        },
        ctx,
      );

      if (res.status >= 200 && res.status < 300) {
        if (cred) {
          await ctx.vault.updateHealth(
            { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
            'healthy',
            `Health probe GET ${healthPath} returned ${res.status}`,
          );
        }
        return {
          connectorId: ctx.connectorId,
          scope: ctx.identityScope,
          subjectId: ctx.subjectId,
          status: 'healthy',
          message: `Health probe GET ${healthPath} returned ${res.status}`,
          checkedAt,
          expiresAt: cred?.payload.expiresAt,
        };
      }

      const health = ctx.authConfig.mfaSupported ? 'mfa_required' : 'expired';
      if (cred) {
        await ctx.vault.updateHealth(
          { connectorId: ctx.connectorId, scope: ctx.identityScope, subjectId: ctx.subjectId },
          health,
          `Health probe GET ${healthPath} returned ${res.status}`,
        );
      }
      return {
        connectorId: ctx.connectorId,
        scope: ctx.identityScope,
        subjectId: ctx.subjectId,
        status: health,
        message: `Health probe GET ${healthPath} returned HTTP ${res.status}`,
        checkedAt,
        mfaReauthHint:
          health === 'mfa_required'
            ? `Re-authenticate via: traceforge auth mfa-bootstrap ${ctx.connectorId}`
            : undefined,
      };
    } catch (err) {
      const isMfa = err instanceof TraceForgeError && err.code === ErrorCodes.MFA_REAUTH_REQUIRED;
      return {
        connectorId: ctx.connectorId,
        scope: ctx.identityScope,
        subjectId: ctx.subjectId,
        status: isMfa ? 'mfa_required' : 'expired',
        message: err instanceof Error ? err.message : String(err),
        checkedAt,
        mfaReauthHint: isMfa ? `Run: traceforge auth mfa-bootstrap ${ctx.connectorId}` : undefined,
      };
    }
  }

  private orderStrategies(
    strategies: AuthStrategyType[],
    requireCustomSigner?: boolean,
  ): AuthStrategyType[] {
    const set = new Set<AuthStrategyType>(strategies);
    if (requireCustomSigner) set.add('custom-signer');
    const nonSigners = [...set].filter((s) => s !== 'custom-signer');
    return set.has('custom-signer') ? [...nonSigners, 'custom-signer'] : nonSigners;
  }

  private async applyChain(
    request: OutboundRequest,
    cred: CredentialRecord | null,
    ctx: AuthExecutionContext,
    orderedTypes: AuthStrategyType[],
  ): Promise<OutboundRequest> {
    let current = { ...request, headers: { ...request.headers } };
    for (const type of orderedTypes) {
      const strategy = builtInStrategies.get(type);
      if (!strategy) continue;
      current = await strategy.applyAuth(current, cred, ctx);
    }
    return current;
  }
}

export function normalizeIdentityScope(
  requested: IdentityScope | undefined,
  defaultMode: IdentityScope,
): IdentityScope {
  return requested ?? defaultMode;
}
