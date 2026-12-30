import http from 'node:http';
import type { RawHttpExchange, SanitizedTraceBundle } from '@traceforge/core';

export interface ReplayFaultConfig {
  /** Force a one-shot HTTP status on the next matching business call (e.g. 401, 429, 500) */
  nextFaultStatus?: number;
  /** Inject a vault probe secret verbatim into the next response body to assert Secret Leak Guard */
  injectLeakSecret?: string;
}

export interface ReplayServerHandle {
  baseUrl: string;
  requestLog: Array<{ method: string; path: string; headers: Record<string, string | string[] | undefined> }>;
  setFault(fault: ReplayFaultConfig): void;
  close(): Promise<void>;
}

function pathMatchesTemplate(recordedPath: string, incomingPath: string): boolean {
  if (recordedPath === incomingPath) return true;
  const recSegs = recordedPath.split('/').filter(Boolean);
  const incSegs = incomingPath.split('/').filter(Boolean);
  if (recSegs.length !== incSegs.length) return false;

  for (let i = 0; i < recSegs.length; i++) {
    const r = recSegs[i]!;
    const c = incSegs[i]!;
    if (r === c) continue;
    // Allow dynamic ID segments to match each other during replay
    const looksDynamic = (s: string) =>
      s.startsWith(':') ||
      /^\d+$/.test(s) ||
      /^[A-Z]{2,6}[-_]\d+$/i.test(s) ||
      /^[0-9a-f-]{8,}$/i.test(s) ||
      s.startsWith('sample_');
    if (looksDynamic(r) || looksDynamic(c)) continue;
    return false;
  }
  return true;
}

/**
 * Ephemeral offline Replay Mock Server seeded purely from a SanitizedTraceBundle.
 * Used in L1 verification to validate operations, auth refresh retries, rate-limit backoff,
 * structured error handling, and secret-leak guards without touching real company infrastructure.
 */
export async function startTraceReplayServer(
  bundle: SanitizedTraceBundle,
): Promise<ReplayServerHandle> {
  const requestLog: ReplayServerHandle['requestLog'] = [];
  let fault: ReplayFaultConfig = {};

  const businessExchanges: Array<{ pathname: string; ex: RawHttpExchange }> = bundle.exchanges.map(
    (ex) => {
      let pathname = '/';
      try {
        pathname = new URL(ex.request.url).pathname;
      } catch {
        pathname = ex.request.url;
      }
      return { pathname, ex };
    },
  );

  const server = http.createServer((req, res) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const fullUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = fullUrl.pathname;

    requestLog.push({ method, path: pathname, headers: req.headers });

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      // Handle synthetic auth refresh / login endpoints cleanly during fault-injection retries
      if (method === 'POST' && /\/auth\/(refresh|login|token)/i.test(pathname)) {
        res.writeHead(200, {
          'content-type': 'application/json',
          'set-cookie': ['nd_sid=replay_session_fresh; Path=/', 'nd_csrf=replay_csrf_fresh; Path=/'],
        });
        res.end(
          JSON.stringify({
            accessToken: 'replay_refreshed_access_token_12345',
            refreshToken: 'replay_refreshed_refresh_token_67890',
            csrfToken: 'replay_csrf_fresh',
          }),
        );
        return;
      }

      if (fault.nextFaultStatus !== undefined) {
        const status = fault.nextFaultStatus;
        fault.nextFaultStatus = undefined;
        res.writeHead(status, {
          'content-type': 'application/json',
          ...(status === 429 ? { 'retry-after': '0' } : {}),
        });
        res.end(JSON.stringify({ error: `Injected fault HTTP ${status}` }));
        return;
      }

      // Find best matching sanitized exchange (prefer 2xx)
      const exactMatches = businessExchanges.filter(
        (item) =>
          item.ex.request.method === method &&
          pathMatchesTemplate(item.pathname, pathname),
      );
      const match =
        exactMatches.find((m) => m.ex.response.status >= 200 && m.ex.response.status < 300) ??
        exactMatches[0];

      if (!match) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `No recorded trace exchange for ${method} ${pathname}` }));
        return;
      }

      let bodyText = match.ex.response.bodyText ?? JSON.stringify(match.ex.response.bodyJson ?? {});
      if (fault.injectLeakSecret) {
        const secret = fault.injectLeakSecret;
        fault.injectLeakSecret = undefined;
        try {
          const parsed = JSON.parse(bodyText) as Record<string, unknown>;
          parsed._leakedProbe = secret;
          bodyText = JSON.stringify(parsed);
        } catch {
          bodyText = `${bodyText} ${secret}`;
        }
      }

      res.writeHead(match.ex.response.status, {
        'content-type': match.ex.response.contentType ?? 'application/json',
      });
      res.end(bodyText);
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    requestLog,
    setFault(next) {
      fault = { ...next };
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
