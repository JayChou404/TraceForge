import type { ResponseBudget } from '@traceforge/core';

export interface ShapedResponseResult {
  data: unknown;
  truncated: boolean;
  byteLength: number;
}

function pruneFields(
  value: unknown,
  omitSet: Set<string>,
  pickSet: Set<string> | null,
  depth = 0,
): unknown {
  if (value === null || value === undefined || depth > 8) return value;

  if (Array.isArray(value)) {
    return value.map((item) => pruneFields(item, omitSet, pickSet, depth + 1));
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (omitSet.has(k)) continue;
      // Apply pickFields on leaf-like item objects (depth >= 1) or top-level if no wrapper array
      if (pickSet && depth > 0 && !pickSet.has(k) && typeof v !== 'object') {
        continue;
      }
      out[k] = pruneFields(v, omitSet, pickSet, depth + 1);
    }
    return out;
  }

  return value;
}

function capArrays(
  value: unknown,
  maxItems: number,
  meta: { truncated: boolean; originalCount?: number; shownCount?: number },
  depth = 0,
): unknown {
  if (value === null || value === undefined || depth > 5) return value;

  if (Array.isArray(value)) {
    if (value.length > maxItems) {
      meta.truncated = true;
      meta.originalCount = Math.max(meta.originalCount ?? 0, value.length);
      meta.shownCount = maxItems;
      return value.slice(0, maxItems).map((i) => capArrays(i, maxItems, meta, depth + 1));
    }
    return value.map((i) => capArrays(i, maxItems, meta, depth + 1));
  }

  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = capArrays(v, maxItems, meta, depth + 1);
    }
    return out;
  }

  return value;
}

/**
 * Shapes upstream responses for optimal LLM context consumption:
 * removes noisy UI fields, bounds list lengths, and enforces maxBytes budget
 * with an actionable `_meta` pagination/narrowing hint when truncated.
 */
export function shapeResponseForAgent(
  raw: unknown,
  budget?: Partial<ResponseBudget>,
): ShapedResponseResult {
  const maxBytes = budget?.maxBytes ?? 32_768;
  const maxItems = budget?.maxItems ?? 25;
  const omitSet = new Set(budget?.omitFields ?? []);
  const pickSet = budget?.pickFields && budget.pickFields.length > 0 ? new Set(budget.pickFields) : null;

  const meta: { truncated: boolean; originalCount?: number; shownCount?: number } = {
    truncated: false,
  };

  let shaped = omitSet.size > 0 || pickSet ? pruneFields(raw, omitSet, pickSet) : raw;
  shaped = capArrays(shaped, maxItems, meta);

  let serialized = JSON.stringify(shaped);
  let byteLength = Buffer.byteLength(serialized ?? '', 'utf8');

  if (byteLength > maxBytes) {
    meta.truncated = true;
    // Try shrinking arrays more aggressively if root is object/array
    if (Array.isArray(shaped)) {
      let limit = Math.max(1, Math.floor(shaped.length / 2));
      while (limit >= 1) {
        const sliced = shaped.slice(0, limit);
        const s = JSON.stringify(sliced);
        if (Buffer.byteLength(s, 'utf8') <= maxBytes - 256 || limit === 1) {
          shaped = sliced;
          meta.shownCount = sliced.length;
          serialized = s;
          byteLength = Buffer.byteLength(s, 'utf8');
          break;
        }
        limit = Math.floor(limit / 2);
      }
    } else if (shaped && typeof shaped === 'object') {
      const preview = serialized.slice(0, Math.max(256, maxBytes - 300));
      shaped = {
        _truncatedPreview: preview,
        _meta: {
          truncated: true,
          originalBytes: byteLength,
          maxBytes,
          hint: 'Response exceeded context budget. Narrow filters, specify smaller limit, or add omitFields in responseBudget.',
        },
      };
      serialized = JSON.stringify(shaped);
      byteLength = Buffer.byteLength(serialized, 'utf8');
      return { data: shaped, truncated: true, byteLength };
    }
  }

  if (meta.truncated && shaped && typeof shaped === 'object' && !Array.isArray(shaped)) {
    shaped = {
      ...(shaped as Record<string, unknown>),
      _meta: {
        truncated: true,
        ...(meta.originalCount !== undefined ? { originalCount: meta.originalCount } : {}),
        ...(meta.shownCount !== undefined ? { shownCount: meta.shownCount } : {}),
        hint: 'Results were capped to protect agent context budget. Use pagination or stricter filters to inspect more items.',
      },
    };
    serialized = JSON.stringify(shaped);
    byteLength = Buffer.byteLength(serialized, 'utf8');
  }

  return {
    data: shaped,
    truncated: meta.truncated,
    byteLength,
  };
}
