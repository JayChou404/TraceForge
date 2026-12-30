# ADR-001: Unidirectional Monorepo DAG & Agent-First Contracts

## Status
Accepted

## Context
TraceForge must be simultaneously operable by two types of autonomous agents: App-Forging Agents (building connectors) and Framework-Evolution Agents (modifying core engines). Without strict dependency boundaries and machine-readable CLI contracts, agents introduce circular imports, mix I/O into domain models, or lose track across long multi-turn sessions.

## Decision
1. Organize TraceForge as a strict `pnpm` TypeScript Monorepo with unidirectional package dependencies verified automatically by `tests/architecture/fitness.test.ts`.
2. Keep `@traceforge/core` 100% pure (zero Node I/O, zero workspace dependencies) as the canonical Zod v4 contract layer.
3. Require all CLI commands to support `--json` returning `CliEnvelope<T>` with deterministic `error.code`, `recoveryHints`, and `nextRecommendedCommand`.
4. Persist workflow progress in `PipelineStateMachine` so any agent can resume cleanly after context compaction.

## Consequences
- Architectural drift is caught immediately in CI before merge.
- Framework-Evolution Agents can add adapters cleanly via registry interfaces without breaking existing connectors.
