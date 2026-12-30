# AGENTS.md — TraceForge Engineering Constitution

Welcome, autonomous agent. **TraceForge** is an Agent-Native TypeScript/Node.js (`pnpm`) engineering framework that transforms internal enterprise web applications and Windows desktop/Electron clients into verified, policy-governed **MCP (Streamable HTTP + stdio) + OpenAPI 3.1/REST + CLI/TS SDK** interfaces.

This file is your **routing constitution**. Read the Golden Invariants below, then load the exact Skill matching your mission.

---

## 1. Mission Routing Table

| Your Goal | Load This Skill First |
| --- | --- |
| Forge a new internal web or Windows desktop/Electron app into a verified Connector | `.agents/skills/forge-new-app/SKILL.md` |
| Fix broken auth (401/403), expired MFA session, CSRF rotation, JS signer changes, or API schema drift | `.agents/skills/debug-auth-drift/SKILL.md` |
| Evolve or extend TraceForge core (new CaptureAdapter, AuthStrategy, StorageAdapter, VaultAdapter, DesktopDriver, Exporter) | `.agents/skills/evolve-framework/SKILL.md` |
| Verify (L0–L3), configure approval policies, hot-reload Gateway, or deploy Docker/K8s | `.agents/skills/verify-and-deploy/SKILL.md` |

For architectural rationale behind every design constraint, consult `docs/ARCHITECTURE.md` and `docs/adr/001..006`.

---

## 2. Seven Non-Negotiable Golden Invariants

Violating any invariant fails CI (`pnpm test:arch`) and blocks deployment:

1. **Redact-First Security Boundary (ADR-002)**
   - Raw captures live ONLY inside gitignored `.traceforge/raw/`.
   - **NEVER** pass raw captures directly to an LLM, **NEVER** copy raw traces into `connectors/`, and **NEVER** commit live cookies, JWTs, API keys, or passwords.
   - Always run `traceforge redact <appId> --json` first and work exclusively from `SanitizedTraceBundle` + `AuthTopology`.
2. **Strict Unidirectional Dependency DAG (ADR-001)**
   - `@traceforge/core` has **ZERO** Node I/O imports and **ZERO** internal workspace dependencies.
   - `connectors/*` may ONLY depend on `@traceforge/core`, `@traceforge/connector-sdk`, `@traceforge/auth-runtime`, and `zod`.
   - Zero circular dependencies across `packages/*`. Always run `pnpm test:arch` after structural edits.
3. **Dual-Layer Connector Abstraction (ADR-003)**
   - **Layer 1 (`operations`)**: 1:1 typed HTTP endpoints with strict Zod input/output schemas, retries, and `requiresCustomSigner` flags.
   - **Layer 2 (`tools`)**: Intent-oriented semantic tools optimized for LLM selection, with **mandatory** `riskLevel` (`read` | `write` | `destructive`), `description` (>= 12 chars), `responseBudget` (to prevent context-window explosion), and `supportsDryRun: true` for mutating tools.
4. **Zero Secret Leakage & Multi-Scope Identity Isolation (ADR-004)**
   - Credentials live exclusively in `SecretVaultAdapter` (AES-256-GCM encrypted at rest).
   - Connectors declaring `per-user` scope MUST never fall back to `"default"`.
   - Secrets are injected only inside `@traceforge/auth-runtime` right before network transmission and verified absent from all outputs/logs.
5. **Anti-Corruption Tiered Verification (ADR-005)**
   - **NEVER** run live write/destructive calls against production during autonomous verification.
   - Progress strictly: `L0 (static + secret scan) -> L1 (offline sanitized trace replay + fault injection) -> L2 (live read-only smoke; writes hard-blocked) -> L3 (dry-run or explicitly isolated sandbox with confirm token)`.
6. **Persistent State Machine Continuity**
   - Always check `traceforge pipeline status <appId> --json` and `traceforge pipeline next <appId> --json` so work survives context compaction and multi-agent handoffs.
7. **Cross-Platform (Linux / macOS / Windows) Parity**
   - Always use `node:path` and `pathToFileURL()` for dynamic ESM imports; never hardcode POSIX-only shell utilities in scripts.

---

## 3. Essential Machine-First Commands

Always prefer `--json` when running CLI commands autonomously so you receive deterministic `CliEnvelope` responses with `nextRecommendedCommand` and `recoveryHints`:

```bash
pnpm build                                       # Compile all TypeScript packages + Web Console
pnpm typecheck                                   # Strict TS checks across all packages + console
pnpm test:arch                                   # Architecture DAG & security fitness guardrails
pnpm test                                        # Unit tests
pnpm test:e2e                                    # Full end-to-end lifecycle proof vs NovaDesk
pnpm traceforge doctor --json                    # Environment, browser, vault & connector self-check
pnpm traceforge pipeline status <appId> --json   # Inspect current pipeline stage & artifacts
pnpm traceforge pipeline next <appId> --json     # Deterministic next command recommendation
pnpm traceforge verify <appId> --tier L0,L1 --json
pnpm traceforge serve --port 4780                # Launch Unified Gateway + MCP + OpenAPI + Web Console
```

---

## 4. Repository Map

- `packages/core` — Zero-IO domain schemas, IRs, error codes, CLI envelopes
- `packages/storage` — Embedded SQLite (Drizzle ORM) + AES-256-GCM Vault + Enterprise adapter registry
- `packages/capture` — Playwright/CDP, Electron/WebView2 CDP, Windows Desktop Proxy, HAR, cURL, OpenAPI ingestion
- `packages/redactor` — Mandatory Secret/Cookie/JWT/CSRF/PII scrubber + Auth Flow Topology extractor
- `packages/analyzer` — Noise filter, URL clustering, JSON Schema inference + optional OpenAI/Anthropic LLM refiner
- `packages/auth-runtime` — Pluggable Auth Strategies, Single-Flight Refresh, MFA Session Keepalive, Custom Signer Hooks, Intranet Proxy/CA/mTLS Transport
- `packages/connector-sdk` — `defineConnector`, `defineOperation`, `defineTool`, Response Shaper, `DesktopDriverAdapter` contract
- `packages/exporters` — MCP Server (Streamable HTTP + stdio), OpenAPI 3.1, CLI/TS SDK generator
- `packages/verifier` — L0–L3 Verification Pyramid + Offline Trace Replay & Fault Injection Server
- `packages/pipeline` — Resumable Pipeline State Machine, Connector Scaffolder, API Drift Detector
- `packages/gateway` — Unified Hono Gateway, Hot-Pluggable Registry, Policy & Rate-Limit Engine, Async Approval Queue, Audit Trail
- `packages/cli` — `traceforge` Machine-First CLI
- `packages/console` — Built-in React 19 + Vite + Tailwind v4 Web Admin Console
- `connectors/` — Business app Connector packages (`_template` is the golden reference)
- `examples/mock-corp-portal` — NovaDesk realistic enterprise target range for E2E validation
- `deploy/` — Production Dockerfiles (Gateway + Standalone Connector), Compose, Kubernetes manifests
