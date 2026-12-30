import {
  ErrorCodes,
  type PipelineStage,
  type PipelineState,
  PipelineStateSchema,
  TraceForgeError,
} from '@traceforge/core';
import type { StateStoreAdapter } from '@traceforge/storage';

export interface NextActionRecommendation {
  appId: string;
  currentStage: PipelineStage;
  nextStage: PipelineStage | null;
  command: string;
  guidance: string;
}

export class PipelineStateMachine {
  constructor(private readonly store: StateStoreAdapter) {}

  async init(appId: string, baseUrl?: string): Promise<PipelineState> {
    const existing = await this.store.getPipeline(appId);
    if (existing) return existing;

    const now = new Date().toISOString();
    const state = PipelineStateSchema.parse({
      appId,
      baseUrl,
      stage: 'INIT',
      createdAt: now,
      updatedAt: now,
      artifacts: {},
      history: [{ stage: 'INIT', timestamp: now, note: 'Pipeline initialized' }],
    });
    await this.store.upsertPipeline(state);
    return state;
  }

  async getStatus(appId: string): Promise<PipelineState> {
    const state = await this.store.getPipeline(appId);
    if (!state) {
      throw new TraceForgeError({
        code: ErrorCodes.NOT_FOUND,
        message: `Pipeline for app "${appId}" not found.`,
        recoverable: true,
        recoveryHints: [`Initialize first: traceforge pipeline init ${appId} --base-url <url>`],
      });
    }
    return state;
  }

  async listAll(): Promise<PipelineState[]> {
    return this.store.listPipelines();
  }

  async transition(
    appId: string,
    nextStage: PipelineStage,
    note: string,
    artifactPatch?: Partial<PipelineState['artifacts']>,
    baseUrl?: string,
  ): Promise<PipelineState> {
    const current = (await this.store.getPipeline(appId)) ?? (await this.init(appId, baseUrl));
    const now = new Date().toISOString();
    const updated = PipelineStateSchema.parse({
      ...current,
      baseUrl: baseUrl ?? current.baseUrl,
      stage: nextStage,
      updatedAt: now,
      artifacts: {
        ...current.artifacts,
        ...(artifactPatch ?? {}),
      },
      history: [...current.history, { stage: nextStage, timestamp: now, note }],
    });
    await this.store.upsertPipeline(updated);
    return updated;
  }

  recommendNext(state: PipelineState): NextActionRecommendation {
    const id = state.appId;
    switch (state.stage) {
      case 'INIT':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'CAPTURED',
          command: `traceforge capture ${id} --source playwright --url ${state.baseUrl ?? '<TARGET_URL>'} --json`,
          guidance:
            'Capture network traffic via Playwright, CDP attach (Chrome/Edge/Electron), Desktop Proxy, HAR, cURL, or OpenAPI.',
        };
      case 'CAPTURED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'REDACTED',
          command: `traceforge redact ${id} --json`,
          guidance:
            'Mandatory security step: scrub secrets, cookies, JWTs, CSRF tokens, and PII into a SanitizedTraceBundle before analysis.',
        };
      case 'REDACTED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'ANALYZED',
          command: `traceforge analyze ${id} --json`,
          guidance:
            'Filter telemetry/static noise, cluster parameterized endpoints, infer schemas, and draft the dual-layer Connector blueprint.',
        };
      case 'ANALYZED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'SCAFFOLDED',
          command: `traceforge scaffold ${id} --json`,
          guidance:
            'Generate connectors/<appId>/ with Layer 1 Operations, Layer 2 Semantic Tools, auth.ts, and L1 sanitized fixtures.',
        };
      case 'AUTH_CONFIGURED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'SCAFFOLDED',
          command: `traceforge scaffold ${id} --json`,
          guidance: 'Scaffold or refine connector source files based on configured auth strategy.',
        };
      case 'SCAFFOLDED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'VERIFIED_L0',
          command: `traceforge verify ${id} --tier L0,L1 --json`,
          guidance:
            'Build connector and run L0 (static contract + zero-secret scan) and L1 (offline sanitized trace replay + fault injection).',
        };
      case 'VERIFIED_L0':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'VERIFIED_L1',
          command: `traceforge verify ${id} --tier L1 --json`,
          guidance: 'Run L1 offline replay and fault-injection verification.',
        };
      case 'VERIFIED_L1':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'VERIFIED_L2',
          command: `traceforge verify ${id} --tier L2 --json`,
          guidance:
            'Configure vault credentials (`traceforge auth set`) and run L2 live read-only smoke verification (mutating tools are hard-blocked).',
        };
      case 'VERIFIED_L2':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'READY_FOR_DEPLOY',
          command: `traceforge verify ${id} --tier L3 --dry-run --json`,
          guidance: 'Run L3 write dry-run verification to validate mutation plans safely before deployment.',
        };
      case 'READY_FOR_DEPLOY':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: 'DEPLOYED',
          command: `traceforge serve --port 4780`,
          guidance:
            'Start or hot-reload the Unified Gateway (`POST /admin/api/connectors/reload`) or build standalone container via `traceforge deploy bundle`.',
        };
      case 'DEPLOYED':
        return {
          appId: id,
          currentStage: state.stage,
          nextStage: null,
          command: `traceforge auth check ${id} --json`,
          guidance: 'Connector is deployed. Periodically monitor auth health and upstream schema drift.',
        };
    }
  }
}
