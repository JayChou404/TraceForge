import crypto from 'node:crypto';
import http from 'node:http';
import {
  type HttpMethod,
  HttpMethodSchema,
  type RawCapture,
  RawCaptureSchema,
  type RawHttpExchange,
} from '@traceforge/core';

export interface DesktopProxyCaptureOptions {
  appId: string;
  baseUrl: string;
  listenHost?: string;
  listenPort?: number;
}

export interface DesktopProxyHandle {
  proxyUrl: string;
  port: number;
  windowsSetupHints: string[];
  getExchangesCount(): number;
  stopAndExport(): Promise<RawCapture>;
}

/**
 * Lightweight local HTTP forward proxy recorder tailored for Windows native desktop
 * clients (.NET, WPF, Win32, Qt) targeting internal HTTP endpoints.
 * For HTTPS MITM decryption of native Windows clients, pair with mitmproxy/Charles/Fiddler
 * and import the exported HAR via `ingestHarFile({ source: 'desktop-proxy' })`.
 */
export async function startDesktopProxyCapture(
  options: DesktopProxyCaptureOptions,
): Promise<DesktopProxyHandle> {
  const host = options.listenHost ?? '127.0.0.1';
  const exchanges: RawHttpExchange[] = [];
  let seq = 0;

  const server = http.createServer((clientReq, clientRes) => {
    const started = Date.now();
    const rawUrl = clientReq.url ?? '/';
    const targetUrl = /^https?:\/\//i.test(rawUrl)
      ? rawUrl
      : new URL(rawUrl, options.baseUrl).toString();

    const parsedTarget = new URL(targetUrl);
    const reqChunks: Buffer[] = [];
    clientReq.on('data', (c: Buffer) => reqChunks.push(c));
    clientReq.on('end', () => {
      const reqBuf = Buffer.concat(reqChunks);
      const reqHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(clientReq.headers)) {
        if (v !== undefined) reqHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
      }

      const upstreamReq = http.request(
        {
          hostname: parsedTarget.hostname,
          port: parsedTarget.port || 80,
          path: parsedTarget.pathname + parsedTarget.search,
          method: clientReq.method,
          headers: clientReq.headers,
        },
        (upstreamRes) => {
          const resChunks: Buffer[] = [];
          upstreamRes.on('data', (c: Buffer) => resChunks.push(c));
          upstreamRes.on('end', () => {
            const resBuf = Buffer.concat(resChunks);
            const resHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(upstreamRes.headers)) {
              if (v !== undefined) {
                resHeaders[k] = Array.isArray(v)
                  ? k.toLowerCase() === 'set-cookie'
                    ? v.join('\n')
                    : v.join(', ')
                  : v;
              }
            }

            clientRes.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
            clientRes.end(resBuf);

            const reqText = reqBuf.length > 0 ? reqBuf.toString('utf8') : undefined;
            const resText = resBuf.length > 0 ? resBuf.toString('utf8') : undefined;
            let reqJson: unknown;
            let resJson: unknown;
            try {
              if (reqText) reqJson = JSON.parse(reqText);
            } catch {
              reqJson = undefined;
            }
            try {
              if (resText) resJson = JSON.parse(resText);
            } catch {
              resJson = undefined;
            }

            const query: Record<string, string> = {};
            for (const [qk, qv] of parsedTarget.searchParams.entries()) query[qk] = qv;

            const parsedMethod = HttpMethodSchema.safeParse(
              (clientReq.method ?? 'GET').toUpperCase(),
            );
            const method: HttpMethod = parsedMethod.success ? parsedMethod.data : 'GET';

            seq += 1;
            exchanges.push({
              id: `proxy_${seq}`,
              timestamp: new Date(started).toISOString(),
              durationMs: Math.max(0, Date.now() - started),
              resourceType: 'xhr',
              request: {
                method,
                url: targetUrl,
                headers: reqHeaders,
                query,
                bodyText: reqText,
                bodyJson: reqJson,
                contentType: reqHeaders['content-type'],
              },
              response: {
                status: upstreamRes.statusCode ?? 502,
                statusText: upstreamRes.statusMessage ?? '',
                headers: resHeaders,
                bodyText: resText,
                bodyJson: resJson,
                contentType: resHeaders['content-type'],
                byteLength: resBuf.byteLength,
              },
            });
          });
        },
      );

      upstreamReq.on('error', (err) => {
        clientRes.writeHead(502, { 'content-type': 'application/json' });
        clientRes.end(JSON.stringify({ error: 'Proxy upstream error', message: err.message }));
      });

      if (reqBuf.length > 0) upstreamReq.write(reqBuf);
      upstreamReq.end();
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.listenPort ?? 0, host, () => resolve());
  });

  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : (options.listenPort ?? 0);
  const proxyUrl = `http://${host}:${port}`;

  return {
    proxyUrl,
    port,
    windowsSetupHints: [
      `Set HTTP_PROXY=${proxyUrl} for CLI/Electron/.NET apps, or configure Windows System Proxy to ${host}:${port}.`,
      `For WinHTTP services on Windows: netsh winhttp set proxy ${host}:${port}`,
      `For HTTPS-encrypted Windows desktop apps, record via mitmproxy/Fiddler/Charles and import HAR with: traceforge capture ${options.appId} --source har --file <export.har>`,
    ],
    getExchangesCount: () => exchanges.length,
    stopAndExport: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      return RawCaptureSchema.parse({
        schemaVersion: '1.0',
        captureId: `cap_${crypto.randomBytes(6).toString('hex')}`,
        appId: options.appId,
        source: 'desktop-proxy',
        baseUrl: options.baseUrl,
        capturedAt: new Date().toISOString(),
        metadata: { proxyUrl },
        exchanges,
      });
    },
  };
}
