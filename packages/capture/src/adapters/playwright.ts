import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  chromium,
  type Browser,
  type BrowserContext,
  type Page,
  type Request,
  type Response,
} from 'playwright-core';
import {
  type CaptureSourceType,
  ErrorCodes,
  type HttpMethod,
  HttpMethodSchema,
  type RawCapture,
  RawCaptureSchema,
  type RawHttpExchange,
  TraceForgeError,
} from '@traceforge/core';

/**
 * Cross-platform browser executable detector supporting Linux, macOS, and Windows (Chrome & Microsoft Edge).
 */
export function detectSystemBrowserExecutable(): string | undefined {
  const envPath = process.env.TRACEFORGE_BROWSER_PATH ?? process.env.CHROME_PATH;
  if (envPath && fs.existsSync(envPath)) return envPath;

  const candidates: string[] = [];
  if (process.platform === 'win32') {
    const pf = process.env['PROGRAMFILES'] ?? 'C:\\Program Files';
    const pf86 = process.env['PROGRAMFILES(X86)'] ?? 'C:\\Program Files (x86)';
    const localAppData = process.env['LOCALAPPDATA'] ?? '';
    candidates.push(
      path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
    );
  } else {
    candidates.push(
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/usr/bin/microsoft-edge',
    );
  }

  return candidates.find((p) => p && fs.existsSync(p));
}

export interface BrowserCaptureStep {
  action: 'goto' | 'click' | 'fill' | 'wait' | 'waitForSelector';
  selector?: string;
  value?: string;
  url?: string;
  waitMs?: number;
  label?: string;
}

export interface PlaywrightCaptureOptions {
  appId: string;
  url: string;
  headless?: boolean;
  executablePath?: string;
  /** Attach to an already logged-in Chrome, Edge, or Electron/WebView2 Windows desktop app */
  cdpUrl?: string;
  /** Reuse a persistent browser profile directory (retains SSO/MFA cookies) */
  userDataDir?: string;
  source?: Extract<
    CaptureSourceType,
    'playwright-auto' | 'cdp-attach' | 'electron-cdp' | 'persistent-profile'
  >;
  /** Optional proxy for corporate intranet */
  proxyUrl?: string;
  /** Declarative scripted UI steps to exercise endpoints */
  steps?: BrowserCaptureStep[];
  /** Optional programmatic callback for rich scripted exploration */
  onPageReady?: (page: Page, setActionContext: (label: string) => void) => Promise<void>;
  /** Wait duration after page load when no steps/callback provided (ms) */
  idleWaitMs?: number;
  /** Optional host filter to avoid capturing unrelated browser tabs during CDP attach */
  includeHosts?: string[];
  /** Optional path to save Playwright storageState (ONLY in isolated vault/session dir) */
  exportStorageStatePath?: string;
}

function safeMethod(method: string): HttpMethod {
  const parsed = HttpMethodSchema.safeParse(method.toUpperCase());
  return parsed.success ? parsed.data : 'GET';
}

function attachNetworkRecorder(
  context: BrowserContext,
  options: { includeHosts?: string[] },
): {
  exchanges: RawHttpExchange[];
  setActionContext: (label: string) => void;
  waitPending: () => Promise<void>;
} {
  const exchanges: RawHttpExchange[] = [];
  const startTimes = new WeakMap<Request, number>();
  let currentActionContext: string | undefined;
  let seq = 0;
  const pendingPromises = new Set<Promise<void>>();

  const shouldRecordUrl = (urlStr: string): boolean => {
    if (!urlStr.startsWith('http://') && !urlStr.startsWith('https://')) return false;
    if (!options.includeHosts || options.includeHosts.length === 0) return true;
    try {
      const host = new URL(urlStr).host;
      return options.includeHosts.some((h) => host === h || host.endsWith(`.${h}`));
    } catch {
      return false;
    }
  };

  context.on('request', (req) => {
    startTimes.set(req, Date.now());
  });

  context.on('response', (res: Response) => {
    const req = res.request();
    const urlStr = req.url();
    if (!shouldRecordUrl(urlStr)) return;

    const actionSnapshot = currentActionContext;
    const task = (async () => {
      const started = startTimes.get(req) ?? Date.now();
      const durationMs = Math.max(0, Date.now() - started);
      const reqHeaders = await req.allHeaders().catch(() => req.headers());
      const resHeaders = await res.allHeaders().catch(() => res.headers());
      const contentType = resHeaders['content-type'] ?? '';
      const resourceType = req.resourceType();

      let bodyText: string | undefined;
      let bodyJson: unknown;
      let byteLength = 0;

      // Capture response bodies for API/text traffic while avoiding huge binary media
      const isTextLike =
        resourceType === 'xhr' ||
        resourceType === 'fetch' ||
        resourceType === 'document' ||
        /json|text|xml|javascript|form/i.test(contentType);

      if (isTextLike) {
        try {
          const buf = await res.body();
          byteLength = buf.byteLength;
          if (byteLength <= 1_048_576) {
            bodyText = buf.toString('utf8');
            if (/json/i.test(contentType) || bodyText.trim().startsWith('{') || bodyText.trim().startsWith('[')) {
              try {
                bodyJson = JSON.parse(bodyText);
              } catch {
                bodyJson = undefined;
              }
            }
          }
        } catch {
          // Response body unavailable (e.g. 204/302/aborted)
        }
      }

      const postData = req.postData() ?? undefined;
      let postJson: unknown;
      if (postData) {
        try {
          postJson = JSON.parse(postData);
        } catch {
          postJson = undefined;
        }
      }

      const query: Record<string, string> = {};
      try {
        const u = new URL(urlStr);
        for (const [k, v] of u.searchParams.entries()) query[k] = v;
      } catch {
        // ignore
      }

      seq += 1;
      exchanges.push({
        id: `pw_${seq}`,
        timestamp: new Date(started).toISOString(),
        durationMs,
        resourceType,
        actionContext: actionSnapshot,
        request: {
          method: safeMethod(req.method()),
          url: urlStr,
          headers: reqHeaders,
          query,
          bodyText: postData,
          bodyJson: postJson,
          contentType: reqHeaders['content-type'],
        },
        response: {
          status: res.status(),
          statusText: res.statusText(),
          headers: resHeaders,
          bodyText,
          bodyJson,
          contentType,
          byteLength,
        },
      });
    })();

    pendingPromises.add(task);
    void task.finally(() => pendingPromises.delete(task));
  });

  return {
    exchanges,
    setActionContext: (label: string) => {
      currentActionContext = label;
    },
    waitPending: async () => {
      await Promise.allSettled([...pendingPromises]);
    },
  };
}

export async function captureWithPlaywright(
  options: PlaywrightCaptureOptions,
): Promise<RawCapture> {
  const executablePath = options.executablePath ?? detectSystemBrowserExecutable();
  let browser: Browser | null = null;
  let context: BrowserContext | null = null;
  let shouldCloseBrowser = true;

  const source: CaptureSourceType =
    options.source ??
    (options.cdpUrl
      ? 'cdp-attach'
      : options.userDataDir
        ? 'persistent-profile'
        : 'playwright-auto');

  try {
    if (options.cdpUrl) {
      browser = await chromium.connectOverCDP(options.cdpUrl);
      shouldCloseBrowser = false; // Never terminate user's live Chrome / Electron app
      context = browser.contexts()[0] ?? (await browser.newContext());
    } else if (options.userDataDir) {
      context = await chromium.launchPersistentContext(options.userDataDir, {
        headless: options.headless ?? true,
        executablePath,
        ...(options.proxyUrl ? { proxy: { server: options.proxyUrl } } : {}),
        ignoreHTTPSErrors: true,
      });
    } else {
      browser = await chromium.launch({
        headless: options.headless ?? true,
        executablePath,
        ...(options.proxyUrl ? { proxy: { server: options.proxyUrl } } : {}),
      });
      context = await browser.newContext({ ignoreHTTPSErrors: true });
    }

    const recorder = attachNetworkRecorder(context, {
      includeHosts: options.includeHosts,
    });

    const page: Page =
      options.cdpUrl && context.pages().length > 0
        ? context.pages()[0]!
        : await context.newPage();

    if (options.url && !options.cdpUrl) {
      recorder.setActionContext(`navigate:${options.url}`);
      await page.goto(options.url, { waitUntil: 'networkidle', timeout: 30_000 });
    } else if (options.url && options.cdpUrl && page.url() === 'about:blank') {
      recorder.setActionContext(`navigate:${options.url}`);
      await page.goto(options.url, { waitUntil: 'networkidle', timeout: 30_000 });
    }

    if (options.steps && options.steps.length > 0) {
      for (const step of options.steps) {
        recorder.setActionContext(step.label ?? `${step.action}:${step.selector ?? step.url ?? ''}`);
        switch (step.action) {
          case 'goto':
            if (step.url) await page.goto(step.url, { waitUntil: 'networkidle', timeout: 30_000 });
            break;
          case 'fill':
            if (step.selector) await page.fill(step.selector, step.value ?? '');
            break;
          case 'click':
            if (step.selector) await page.click(step.selector);
            break;
          case 'waitForSelector':
            if (step.selector) await page.waitForSelector(step.selector, { timeout: 15_000 });
            break;
          case 'wait':
            await page.waitForTimeout(step.waitMs ?? 1000);
            break;
        }
      }
    }

    if (options.onPageReady) {
      await options.onPageReady(page, recorder.setActionContext);
    }

    if (!options.steps?.length && !options.onPageReady) {
      await page.waitForTimeout(options.idleWaitMs ?? 2000);
    } else {
      await page.waitForTimeout(300);
    }

    await recorder.waitPending();

    if (options.exportStorageStatePath) {
      fs.mkdirSync(path.dirname(options.exportStorageStatePath), { recursive: true });
      await context.storageState({ path: options.exportStorageStatePath });
    }

    const parsedBase = new URL(options.url).origin;
    return RawCaptureSchema.parse({
      schemaVersion: '1.0',
      captureId: `cap_${crypto.randomBytes(6).toString('hex')}`,
      appId: options.appId,
      source,
      baseUrl: parsedBase,
      capturedAt: new Date().toISOString(),
      metadata: {
        executablePath: executablePath ?? 'playwright-bundled',
        cdpAttached: Boolean(options.cdpUrl),
        persistentProfile: Boolean(options.userDataDir),
      },
      exchanges: recorder.exchanges,
    });
  } catch (err) {
    throw new TraceForgeError({
      code: ErrorCodes.CAPTURE_FAILED,
      message: `Playwright/CDP capture failed: ${err instanceof Error ? err.message : String(err)}`,
      recoverable: true,
      recoveryHints: [
        'Ensure Chrome/Edge is installed or set TRACEFORGE_BROWSER_PATH.',
        'For Electron/WebView2 Windows desktop apps, start the app with --remote-debugging-port=9222 and pass --cdp-url http://127.0.0.1:9222.',
      ],
      cause: err,
    });
  } finally {
    if (shouldCloseBrowser) {
      if (context && !browser) {
        await context.close().catch(() => {});
      }
      if (browser) {
        await browser.close().catch(() => {});
      }
    }
  }
}
