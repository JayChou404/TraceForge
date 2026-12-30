import fs from 'node:fs';
import { Agent, ProxyAgent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { ErrorCodes, type TransportConfig, TraceForgeError } from '@traceforge/core';
import type { HttpTransport, OutboundRequest, UpstreamResponse } from './types.js';

function hostMatchesNoProxy(hostname: string, noProxyList: string[]): boolean {
  const lower = hostname.toLowerCase();
  for (const rule of noProxyList) {
    const clean = rule.trim().toLowerCase();
    if (!clean) continue;
    if (clean === '*') return true;
    if (clean === lower) return true;
    if (clean.startsWith('.') && lower.endsWith(clean)) return true;
    if (lower.endsWith(`.${clean}`)) return true;
  }
  return false;
}

function buildTlsOptions(config?: Partial<TransportConfig>): Record<string, unknown> {
  const tls: Record<string, unknown> = {
    rejectUnauthorized: config?.rejectUnauthorized ?? true,
  };
  const caPath = config?.caCertPath ?? process.env.TRACEFORGE_CA_CERT_PATH;
  if (config?.caPem) {
    tls.ca = config.caPem;
  } else if (caPath && fs.existsSync(caPath)) {
    tls.ca = fs.readFileSync(caPath);
  }
  if (config?.clientCertPath && fs.existsSync(config.clientCertPath)) {
    tls.cert = fs.readFileSync(config.clientCertPath);
  }
  if (config?.clientKeyPath && fs.existsSync(config.clientKeyPath)) {
    tls.key = fs.readFileSync(config.clientKeyPath);
  }
  if (config?.clientKeyPassphrase) {
    tls.passphrase = config.clientKeyPassphrase;
  }
  return tls;
}

/**
 * Intranet-aware HTTP transport powered by undici.
 * Supports corporate HTTP/HTTPS proxies (with NO_PROXY bypass), custom enterprise Root CAs,
 * and mutual TLS (mTLS) client certificates.
 */
export class IntranetHttpTransport implements HttpTransport {
  private readonly timeoutMs: number;
  private readonly proxyUrl?: string;
  private readonly noProxy: string[];
  private readonly directAgent: Agent;
  private readonly proxyAgent?: ProxyAgent;

  constructor(config?: Partial<TransportConfig>) {
    this.timeoutMs = config?.timeoutMs ?? 15_000;
    const envProxy = process.env.TRACEFORGE_HTTP_PROXY ?? process.env.HTTPS_PROXY ?? process.env.HTTP_PROXY;
    this.proxyUrl = config?.proxyUrl ?? (envProxy || undefined);
    const envNoProxy = (process.env.TRACEFORGE_NO_PROXY ?? process.env.NO_PROXY ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    this.noProxy = [...new Set([...(config?.noProxy ?? []), ...envNoProxy, 'localhost', '127.0.0.1'])];

    const tlsOpts = buildTlsOptions(config);
    this.directAgent = new Agent({ connect: tlsOpts });
    if (this.proxyUrl) {
      this.proxyAgent = new ProxyAgent({
        uri: this.proxyUrl,
        requestTls: tlsOpts,
      });
    }
  }

  private selectDispatcher(urlStr: string): Dispatcher {
    if (!this.proxyAgent) return this.directAgent;
    try {
      const hostname = new URL(urlStr).hostname;
      if (hostMatchesNoProxy(hostname, this.noProxy)) {
        return this.directAgent;
      }
    } catch {
      return this.directAgent;
    }
    return this.proxyAgent;
  }

  async send(req: OutboundRequest): Promise<UpstreamResponse> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const res = await undiciFetch(req.url, {
        method: req.method,
        headers: req.headers,
        body: req.method === 'GET' || req.method === 'HEAD' ? undefined : req.bodyText,
        dispatcher: this.selectDispatcher(req.url),
        signal: controller.signal,
      });

      const bodyText = await res.text();
      const headers: Record<string, string> = {};
      res.headers.forEach((value, key) => {
        const lower = key.toLowerCase();
        if (headers[lower] !== undefined) {
          headers[lower] = lower === 'set-cookie' ? `${headers[lower]}\n${value}` : `${headers[lower]}, ${value}`;
        } else {
          headers[lower] = value;
        }
      });

      // Capture raw Set-Cookie headers cleanly when undici provides getSetCookie()
      const maybeSetCookies =
        typeof (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie === 'function'
          ? (res.headers as unknown as { getSetCookie: () => string[] }).getSetCookie()
          : [];
      if (maybeSetCookies.length > 0) {
        headers['set-cookie'] = maybeSetCookies.join('\n');
      }

      let bodyJson: unknown;
      if (bodyText.trim().startsWith('{') || bodyText.trim().startsWith('[')) {
        try {
          bodyJson = JSON.parse(bodyText);
        } catch {
          bodyJson = undefined;
        }
      }

      return {
        status: res.status,
        statusText: res.statusText,
        headers,
        bodyText,
        bodyJson,
      };
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        throw new TraceForgeError({
          code: ErrorCodes.UPSTREAM_TIMEOUT,
          message: `Upstream request timed out after ${this.timeoutMs}ms: ${req.method} ${req.path}`,
          recoverable: true,
          recoveryHints: ['Increase transport.timeoutMs or check corporate proxy/VPN connectivity.'],
          cause: err,
        });
      }
      throw new TraceForgeError({
        code: ErrorCodes.UPSTREAM_HTTP_ERROR,
        message: `Network error calling ${req.method} ${req.url}: ${err instanceof Error ? err.message : String(err)}`,
        recoverable: true,
        recoveryHints: [
          'Check baseUrl reachability, TRACEFORGE_HTTP_PROXY, and custom CA certificate settings.',
        ],
        cause: err,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async close(): Promise<void> {
    await this.directAgent.close().catch(() => {});
    if (this.proxyAgent) {
      await this.proxyAgent.close().catch(() => {});
    }
  }
}
