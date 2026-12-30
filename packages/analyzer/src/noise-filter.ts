import type { RawHttpExchange } from '@traceforge/core';

const STATIC_RESOURCE_TYPES = new Set([
  'stylesheet',
  'script',
  'image',
  'font',
  'media',
  'manifest',
  'websocket',
  'eventsource',
]);

const STATIC_EXT_REGEX =
  /\.(js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf)(\?.*)?$/i;

const TELEMETRY_PATH_REGEX =
  /\/(telemetry|analytics|metrics|beacon|sentry|track|rum|collect|log-event|pixel|gtag)(\/|$)/i;

const HEARTBEAT_PATH_REGEX = /\/(ping|heartbeat|keepalive|healthz|readyz|livez)(\/|$)/i;

export interface NoiseFilterResult {
  kept: RawHttpExchange[];
  droppedByReason: Record<string, number>;
}

export function filterTraceNoise(
  exchanges: RawHttpExchange[],
  options?: { keepDocuments?: boolean },
): NoiseFilterResult {
  const kept: RawHttpExchange[] = [];
  const droppedByReason: Record<string, number> = {};

  const drop = (reason: string) => {
    droppedByReason[reason] = (droppedByReason[reason] ?? 0) + 1;
  };

  for (const ex of exchanges) {
    if (ex.request.method === 'OPTIONS') {
      drop('cors_preflight');
      continue;
    }

    if (STATIC_RESOURCE_TYPES.has(ex.resourceType.toLowerCase())) {
      drop(`static_resource:${ex.resourceType.toLowerCase()}`);
      continue;
    }

    let pathname = ex.request.url;
    try {
      pathname = new URL(ex.request.url).pathname;
    } catch {
      // keep raw
    }

    if (STATIC_EXT_REGEX.test(pathname)) {
      drop('static_extension');
      continue;
    }

    if (TELEMETRY_PATH_REGEX.test(pathname)) {
      drop('telemetry_beacon');
      continue;
    }

    if (HEARTBEAT_PATH_REGEX.test(pathname)) {
      drop('heartbeat_poll');
      continue;
    }

    const resCt = (ex.response.contentType ?? ex.response.headers['content-type'] ?? '').toLowerCase();
    if (!options?.keepDocuments && (ex.resourceType === 'document' || resCt.includes('text/html'))) {
      drop('html_document');
      continue;
    }

    kept.push(ex);
  }

  return { kept, droppedByReason };
}
