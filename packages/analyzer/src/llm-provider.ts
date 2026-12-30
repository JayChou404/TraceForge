import {
  type AnalysisReport,
  type BlueprintToolDraft,
  BlueprintToolDraftSchema,
  ErrorCodes,
  TraceForgeError,
} from '@traceforge/core';

export interface LlmMessage {
  role: 'system' | 'user';
  content: string;
}

export interface LlmProvider {
  readonly name: string;
  readonly model: string;
  completeJson(messages: LlmMessage[]): Promise<string>;
}

export interface LlmConfig {
  provider: 'openai' | 'anthropic';
  baseUrl: string;
  apiKey: string;
  model: string;
}

/**
 * Resolves an optional LLM provider from environment variables.
 * Returns null when unconfigured so TraceForge runs 100% deterministically
 * (ideal when driven by an external Coding Agent).
 */
export function resolveLlmProviderFromEnv(): LlmProvider | null {
  const provider = process.env.TRACEFORGE_LLM_PROVIDER?.toLowerCase();
  const apiKey = process.env.TRACEFORGE_LLM_API_KEY;
  const model = process.env.TRACEFORGE_LLM_MODEL;
  if (!provider || !apiKey || !model) return null;

  if (provider === 'openai') {
    return createOpenAiCompatibleProvider({
      baseUrl: process.env.TRACEFORGE_LLM_BASE_URL ?? 'https://api.openai.com/v1',
      apiKey,
      model,
    });
  }
  if (provider === 'anthropic') {
    return createAnthropicCompatibleProvider({
      baseUrl: process.env.TRACEFORGE_LLM_BASE_URL ?? 'https://api.anthropic.com/v1',
      apiKey,
      model,
    });
  }
  return null;
}

export function createOpenAiCompatibleProvider(config: {
  baseUrl: string;
  apiKey: string;
  model: string;
}): LlmProvider {
  return {
    name: 'openai-compatible',
    model: config.model,
    async completeJson(messages: LlmMessage[]): Promise<string> {
      const endpoint = `${config.baseUrl.replace(/\/$/, '')}/chat/completions`;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${config.apiKey}`,
        },
        body: JSON.stringify({
          model: config.model,
          temperature: 0.1,
          response_format: { type: 'json_object' },
          messages,
        }),
      });
      if (!res.ok) {
        throw new TraceForgeError({
          code: ErrorCodes.UPSTREAM_HTTP_ERROR,
          message: `OpenAI-compatible LLM request failed with status ${res.status}`,
          recoverable: true,
          recoveryHints: ['Run analyzer with --llm off to use deterministic mode, or check TRACEFORGE_LLM_* env vars.'],
        });
      }
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      return data.choices?.[0]?.message?.content ?? '{}';
    },
  };
}

export function createAnthropicCompatibleProvider(config: {
  baseUrl: string;
  apiKey: string;
  model: string;
}): LlmProvider {
  return {
    name: 'anthropic-compatible',
    model: config.model,
    async completeJson(messages: LlmMessage[]): Promise<string> {
      const endpoint = `${config.baseUrl.replace(/\/$/, '')}/messages`;
      const system = messages
        .filter((m) => m.role === 'system')
        .map((m) => m.content)
        .join('\n');
      const userMessages = messages
        .filter((m) => m.role !== 'system')
        .map((m) => ({ role: 'user' as const, content: m.content }));

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: config.model,
          max_tokens: 4096,
          temperature: 0.1,
          ...(system ? { system } : {}),
          messages: userMessages,
        }),
      });
      if (!res.ok) {
        throw new TraceForgeError({
          code: ErrorCodes.UPSTREAM_HTTP_ERROR,
          message: `Anthropic-compatible LLM request failed with status ${res.status}`,
          recoverable: true,
          recoveryHints: ['Run analyzer with --llm off to use deterministic mode, or check TRACEFORGE_LLM_* env vars.'],
        });
      }
      const data = (await res.json()) as {
        content?: Array<{ type: string; text?: string }>;
      };
      return data.content?.find((c) => c.type === 'text')?.text ?? '{}';
    },
  };
}

export async function refineToolsWithLlm(
  report: AnalysisReport,
  provider: LlmProvider,
): Promise<BlueprintToolDraft[]> {
  const promptPayload = {
    appId: report.appId,
    endpoints: report.endpoints
      .filter((e) => !e.isAuthEndpoint)
      .map((e) => ({
        id: e.id,
        method: e.method,
        pathTemplate: e.pathTemplate,
        queryParams: e.queryParams,
        suggestedRiskLevel: e.suggestedRiskLevel,
        sampleActions: e.sampleActions,
      })),
    currentDraftTools: report.recommendedTools,
  };

  const rawText = await provider.completeJson([
    {
      role: 'system',
      content:
        'You refine API endpoint clusters into concise, semantic, LLM-friendly agent tools. Return JSON: { "tools": [{ "name": "snake_case", "description": "...", "riskLevel": "read|write|destructive", "idempotent": true|false, "supportsDryRun": true|false, "operationIds": ["..."], "suggestedOmitFields": ["..."] }] }. Never include secrets.',
    },
    {
      role: 'user',
      content: JSON.stringify(promptPayload),
    },
  ]);

  const jsonMatch = rawText.match(/\{[\s\S]*\}/);
  if (!jsonMatch) return report.recommendedTools;

  try {
    const parsed = JSON.parse(jsonMatch[0]) as { tools?: unknown[] };
    if (!Array.isArray(parsed.tools) || parsed.tools.length === 0) {
      return report.recommendedTools;
    }
    return parsed.tools.map((t) => BlueprintToolDraftSchema.parse(t));
  } catch {
    return report.recommendedTools;
  }
}
