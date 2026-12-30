import { z } from 'zod';

/**
 * Safely converts any Zod v4 schema into a standard JSON Schema object
 * suitable for OpenAPI 3.1, MCP tool definitions, and Console Playground forms.
 */
export function zodToJsonSchemaSafe(schema: z.ZodType): Record<string, unknown> {
  try {
    const jsonSchema = z.toJSONSchema(schema, {
      target: 'draft-2020-12',
      unrepresentable: 'any',
    });
    if (jsonSchema && typeof jsonSchema === 'object') {
      return jsonSchema as Record<string, unknown>;
    }
  } catch {
    // Fallback for exotic transforms/custom schemas
  }
  return { type: 'object', additionalProperties: true };
}
