# ADR-005: 4-Tier Anti-Corruption Verification Pyramid

## Status
Accepted

## Context
Autonomous coding agents verifying newly generated enterprise connectors against live internal systems risk mutating or deleting real production records if verification is not strictly stratified.

## Decision
Enforce four progressive verification tiers in `@traceforge/verifier`:
- **L0 (Static & Security)**: Manifest validation, tool risk/schema checks, zero raw secret/capture scan.
- **L1 (Offline Replay & Fault Injection)**: Local Replay Mock Server seeded from `SanitizedTraceBundle`, verifying operations, dry-run zero-side-effect behavior, 401 refresh retry, 429 backoff retry, and outbound secret-leak blocking.
- **L2 (Live Read-Only Smoke)**: Executes auth health probe and `read` tools against live upstream while **engine-hard-blocking** all `write` and `destructive` tools.
- **L3 (Controlled Write)**: Defaults strictly to `dryRun: true`; live mutations require BOTH `--allow-write-env` and `--confirm-token` plus optional cleanup hooks.

## Consequences
- Agents can autonomously test connectors to high confidence (L0–L2 + L3 dry-run) with zero risk of corrupting corporate production data.
