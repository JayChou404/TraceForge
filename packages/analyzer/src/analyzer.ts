import {
  type AnalysisReport,
  AnalysisReportSchema,
  type SanitizedTraceBundle,
  SanitizedTraceBundleSchema,
} from '@traceforge/core';
import { clusterEndpoints } from './endpoint-clusterer.js';
import { type LlmProvider, refineToolsWithLlm, resolveLlmProviderFromEnv } from './llm-provider.js';
import { filterTraceNoise } from './noise-filter.js';

export interface AnalyzeOptions {
  /** 'auto' uses TRACEFORGE_LLM_* if configured; 'off' forces 100% deterministic mode */
  llmMode?: 'auto' | 'off';
  llmProvider?: LlmProvider;
}

/**
 * Analyzes a MANDATORILY SANITIZED TraceBundle into a structured AnalysisReport
 * containing denoised endpoint clusters, inferred schemas, and recommended dual-layer tools.
 */
export async function analyzeTraceBundle(
  bundle: SanitizedTraceBundle,
  options: AnalyzeOptions = {},
): Promise<AnalysisReport> {
  const validatedBundle = SanitizedTraceBundleSchema.parse(bundle);
  const { kept, droppedByReason } = filterTraceNoise(validatedBundle.exchanges);
  const { endpoints, recommendedTools } = clusterEndpoints(kept, validatedBundle.authTopology);

  const baseReport: AnalysisReport = AnalysisReportSchema.parse({
    schemaVersion: '1.0',
    appId: validatedBundle.appId,
    baseUrl: validatedBundle.baseUrl,
    bundleId: validatedBundle.bundleId,
    analyzedAt: new Date().toISOString(),
    mode: 'deterministic',
    noiseFilterSummary: {
      totalExchanges: validatedBundle.exchanges.length,
      keptExchanges: kept.length,
      droppedExchanges: validatedBundle.exchanges.length - kept.length,
      droppedByReason,
    },
    authTopology: validatedBundle.authTopology,
    endpoints,
    recommendedTools,
  });

  const provider =
    options.llmMode === 'off'
      ? null
      : (options.llmProvider ?? resolveLlmProviderFromEnv());

  if (!provider) {
    return baseReport;
  }

  const refinedTools = await refineToolsWithLlm(baseReport, provider);
  return AnalysisReportSchema.parse({
    ...baseReport,
    mode: 'llm-refined',
    llmModelUsed: `${provider.name}:${provider.model}`,
    recommendedTools: refinedTools,
  });
}
