# TraceForge

> **Agent-Native Engineering Framework** for turning enterprise web applications and Windows desktop/Electron clients into verified, policy-governed **MCP + OpenAPI 3.1/REST + CLI/TS SDK** interfaces.

## Why TraceForge?

Instead of repeatedly prompting an AI agent by hand to sniff APIs, decipher cookies/CSRF/JWT/HMAC signing, build an adapter, and hope it doesn't mutate production data, **TraceForge** engineers the entire lifecycle into a deterministic, resumable, security-hardened pipeline:

```text
Multi-Source Sniffing (Playwright / CDP / Electron / Windows Desktop Proxy / HAR / cURL / OpenAPI)
   │
   ▼  [.traceforge/raw/ (0600, gitignored)]
Mandatory Redact-First Engine (@traceforge/redactor) ──► Auth Flow Topology Graph
   │
   ▼  [SanitizedTraceBundle — zero secrets, safe for LLMs & L1 fixtures]
Deterministic + Optional LLM Analyzer (@traceforge/analyzer)
   │
   ▼  [Dual-Layer Blueprint: Operations + Semantic Tools + Context Budget]
Connector Scaffolder & Pipeline State Machine (@traceforge/pipeline)
   │
   ▼  [connectors/<appId>/]
4-Tier Anti-Corruption Verification (L0 Static → L1 Replay+Faults → L2 Live Read-Only → L3 Controlled Write)
   │
   ▼
Unified Multi-App Gateway + Policy/Approval Queue + Embedded Web Console
   ├── MCP Server (Streamable HTTP `/mcp` & `/mcp/:id` + `traceforge mcp` stdio)
   ├── OpenAPI 3.1 (`/openapi.json`) & REST (`/api/v1/apps/:id/tools/:tool`)
   └── Machine-First CLI (`traceforge invoke`) & Generated TypeScript SDK
```

## Quick Start

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm test:arch     # Architecture DAG & security fitness guardrails
pnpm test          # Core unit tests
pnpm test:e2e      # Full E2E lifecycle proof against built-in NovaDesk mock portal
```

Start the Unified Gateway & Built-in Web Admin Console:
```bash
pnpm traceforge serve --port 4780
# Open http://127.0.0.1:4780
```

## For Autonomous Agents

- Start with [`AGENTS.md`](./AGENTS.md) for the Engineering Constitution and non-negotiable invariants.
- Follow the modular playbooks in [`.agents/skills/`](./.agents/skills/):
  - `forge-new-app` — End-to-end capture → redact → analyze → scaffold → verify → deploy
  - `debug-auth-drift` — Diagnose 401/403, MFA expiry, CSRF rotation, JS signer changes & API drift
  - `evolve-framework` — Extend core packages safely while honoring DAG & security fitness rules
  - `verify-and-deploy` — Run L0–L3 checks, configure policies/approvals & deploy Docker/K8s
- Read [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) and [`docs/adr/`](./docs/adr/).
