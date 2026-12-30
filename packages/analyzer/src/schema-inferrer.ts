export type JsonSchema = Record<string, unknown>;

const BLOATED_FIELD_PATTERN =
  /^(_ui|_debug|_internal|internalDebug|debugInfo|uiMeta|renderMeta|renderHints|rawHtml|debugTrace|auditTrailRaw|trackingPayload)/i;

function inferSingle(value: unknown, depth = 0): JsonSchema {
  if (depth > 6) return {};
  if (value === null) return { type: 'null' };
  if (Array.isArray(value)) {
    if (value.length === 0) return { type: 'array', items: {} };
    let mergedItem = inferSingle(value[0], depth + 1);
    for (let i = 1; i < Math.min(value.length, 10); i++) {
      mergedItem = mergeJsonSchemas(mergedItem, inferSingle(value[i], depth + 1));
    }
    return { type: 'array', items: mergedItem };
  }
  switch (typeof value) {
    case 'string':
      return { type: 'string' };
    case 'number':
      return Number.isInteger(value) ? { type: 'integer' } : { type: 'number' };
    case 'boolean':
      return { type: 'boolean' };
    case 'object': {
      const properties: Record<string, JsonSchema> = {};
      const required: string[] = [];
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        properties[k] = inferSingle(v, depth + 1);
        if (v !== undefined && v !== null) required.push(k);
      }
      return {
        type: 'object',
        properties,
        ...(required.length > 0 ? { required: required.sort() } : {}),
      };
    }
    default:
      return {};
  }
}

export function mergeJsonSchemas(a: JsonSchema, b: JsonSchema): JsonSchema {
  if (!a || Object.keys(a).length === 0) return b;
  if (!b || Object.keys(b).length === 0) return a;

  if (a.type === 'integer' && b.type === 'number') return { type: 'number' };
  if (a.type === 'number' && b.type === 'integer') return { type: 'number' };

  if (a.type === 'object' && b.type === 'object') {
    const propsA = (a.properties ?? {}) as Record<string, JsonSchema>;
    const propsB = (b.properties ?? {}) as Record<string, JsonSchema>;
    const mergedProps: Record<string, JsonSchema> = {};
    const keys = new Set([...Object.keys(propsA), ...Object.keys(propsB)]);
    for (const k of keys) {
      if (propsA[k] && propsB[k]) {
        mergedProps[k] = mergeJsonSchemas(propsA[k]!, propsB[k]!);
      } else {
        mergedProps[k] = (propsA[k] ?? propsB[k])!;
      }
    }
    const reqA = new Set((a.required as string[] | undefined) ?? []);
    const reqB = new Set((b.required as string[] | undefined) ?? []);
    const required = [...reqA].filter((k) => reqB.has(k)).sort();
    return {
      type: 'object',
      properties: mergedProps,
      ...(required.length > 0 ? { required } : {}),
    };
  }

  if (a.type === 'array' && b.type === 'array') {
    return {
      type: 'array',
      items: mergeJsonSchemas(
        (a.items as JsonSchema | undefined) ?? {},
        (b.items as JsonSchema | undefined) ?? {},
      ),
    };
  }

  if (a.type === b.type) return a;
  return {};
}

export function inferMergedSchema(samples: unknown[]): JsonSchema | undefined {
  const valid = samples.filter((s) => s !== undefined);
  if (valid.length === 0) return undefined;
  let schema = inferSingle(valid[0]);
  for (let i = 1; i < valid.length; i++) {
    schema = mergeJsonSchemas(schema, inferSingle(valid[i]));
  }
  return schema;
}

export function detectBloatedFields(schema?: JsonSchema): string[] {
  if (!schema) return [];
  const found = new Set<string>();
  const walk = (node: JsonSchema, depth = 0) => {
    if (depth > 4) return;
    if (node.type === 'object' && node.properties && typeof node.properties === 'object') {
      for (const [k, v] of Object.entries(node.properties as Record<string, JsonSchema>)) {
        if (BLOATED_FIELD_PATTERN.test(k)) {
          found.add(k);
        }
        walk(v, depth + 1);
      }
    } else if (node.type === 'array' && node.items && typeof node.items === 'object') {
      walk(node.items as JsonSchema, depth + 1);
    }
  };
  walk(schema);
  return [...found];
}
