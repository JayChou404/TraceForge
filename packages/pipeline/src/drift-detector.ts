import type { ConnectorDefinition } from '@traceforge/connector-sdk';
import {
  type AnalysisReport,
  type DriftItem,
  type DriftReport,
  DriftReportSchema,
} from '@traceforge/core';

/**
 * Compares an existing deployed ConnectorDefinition against a newly captured AnalysisReport
 * to detect breaking API removals, newly discovered endpoints, auth strategy changes, or schema drift.
 */
export function detectConnectorDrift(
  connector: ConnectorDefinition,
  latestAnalysis: AnalysisReport,
): DriftReport {
  const items: DriftItem[] = [];

  const existingOps = new Map(
    connector.operations.map((op) => [`${op.method} ${op.pathTemplate}`, op]),
  );
  const latestEps = new Map(
    latestAnalysis.endpoints
      .filter((e) => !e.isAuthEndpoint)
      .map((ep) => [`${ep.method} ${ep.pathTemplate}`, ep]),
  );

  // Check for endpoints in connector that disappeared or changed auth/signer requirements
  for (const [sig, op] of existingOps.entries()) {
    const matched = latestEps.get(sig);
    if (!matched) {
      items.push({
        endpoint: sig,
        severity: 'warning',
        category: 'missing_endpoint',
        message: `Operation "${op.id}" (${sig}) was not observed in the latest trace capture.`,
        suggestedFix: 'Confirm whether the endpoint was deprecated or simply not exercised during capture.',
      });
      continue;
    }

    if (matched.requiresCustomSigner && !op.requiresCustomSigner) {
      items.push({
        endpoint: sig,
        severity: 'breaking',
        category: 'auth_changed',
        message: `Endpoint ${sig} now appears to require a dynamic custom signature header.`,
        suggestedFix: `Set requiresCustomSigner: true on operation "${op.id}" and update auth.ts CustomSignerHook.`,
      });
    }
  }

  // Check for newly observed endpoints
  for (const [sig] of latestEps.entries()) {
    if (!existingOps.has(sig)) {
      items.push({
        endpoint: sig,
        severity: 'info',
        category: 'new_endpoint',
        message: `Newly discovered endpoint ${sig} is not yet encapsulated in connector "${connector.manifest.id}".`,
        suggestedFix: 'Add a Layer 1 Operation and expose via a Layer 2 Semantic Tool if useful for agents.',
      });
    }
  }

  // Check auth topology drift
  const declaredStrategies = new Set(connector.manifest.auth.strategies);
  for (const detected of latestAnalysis.authTopology.detectedStrategies) {
    if (detected !== 'none' && !declaredStrategies.has(detected)) {
      items.push({
        endpoint: 'AUTH_TOPOLOGY',
        severity: 'breaking',
        category: 'auth_changed',
        message: `Upstream now exhibits auth strategy "${detected}" which is not configured in manifest.auth.strategies.`,
        suggestedFix: `Update manifest.ts auth.strategies to include "${detected}" and verify via L1/L2.`,
      });
    }
  }

  return DriftReportSchema.parse({
    connectorId: connector.manifest.id,
    checkedAt: new Date().toISOString(),
    hasBreakingDrift: items.some((i) => i.severity === 'breaking'),
    items,
  });
}
