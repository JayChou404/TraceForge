---
name: evolve-framework
description: Authoritative engineering guide for autonomous agents extending or refactoring TraceForge core packages without breaking DAG, security, or contract invariants.
---

# Skill: Evolve TraceForge Core Framework (`evolve-framework`)

Use this playbook when adding new capabilities to TraceForge itself (not just adding a business app connector).

## 1. Respect the Strict Package Dependency DAG
Before adding ANY import or workspace dependency, verify direction:
- `@traceforge/core`: **ZERO** internal deps, **ZERO** Node I/O (`fs`, `http`, `crypto`, `child_process`).
- `@traceforge/storage`, `@traceforge/redactor`, `@traceforge/capture`, `@traceforge/analyzer`: depend ONLY on `@traceforge/core`.
- `@traceforge/auth-runtime`: depends ONLY on `@traceforge/core`, `@traceforge/storage`.
- `@traceforge/connector-sdk`: depends ONLY on `@traceforge/core`, `@traceforge/storage`, `@traceforge/auth-runtime`.
- `@traceforge/exporters`: depends ONLY on `@traceforge/core`, `@traceforge/connector-sdk`.
- `@traceforge/verifier`: depends ONLY on `@traceforge/core`, `@traceforge/storage`, `@traceforge/redactor`, `@traceforge/auth-runtime`, `@traceforge/connector-sdk`.
- `@traceforge/pipeline`: orchestrates capture/redactor/analyzer/verifier/storage.
- `@traceforge/gateway`: depends on core/storage/redactor/auth-runtime/connector-sdk/exporters (never on `cli`).
- `@traceforge/cli`: top-level composition root.

## 2. Official Extension Points (Prefer Registration over Forking Core)

| Extension Need | Where to Implement | Registration / Contract |
| --- | --- | --- |
| New Auth Strategy (e.g. Kerberos/NTLM, SAML) | `packages/auth-runtime/src/` | Implement `AuthStrategy` + call `registerAuthStrategy()` |
| Enterprise Database Backend (PostgreSQL) | `packages/storage/src/adapters/` | Implement `StateStoreAdapter` + call `registerStateStoreBackend('postgres', ...)` |
| Enterprise Secret Vault (HashiCorp Vault / KMS) | `packages/storage/src/adapters/` | Implement `SecretVaultAdapter` + call `registerVaultBackend('hashicorp-vault', ...)` |
| Windows Native UIA / RPA Driver (Layer 3) | New package or `packages/connector-sdk/` | Implement `DesktopDriverAdapter` + call `registerDesktopDriver()` |
| New Capture Source (e.g. mitmproxy live stream, Charles `.chlsj`) | `packages/capture/src/adapters/` | Output strictly validated `RawCaptureSchema` |
| New LLM Provider | `packages/analyzer/src/llm-provider.ts` | Implement `LlmProvider` interface (ONLY accept `SanitizedTraceBundle`!) |
| New Output Surface (e.g. GraphQL / gRPC) | `packages/exporters/src/` | Accept `ConnectorDefinition[]` + `ToolInvokeFn` |

## 3. Mandatory Verification Gate for Framework Changes
Every change to `packages/*` MUST pass all five checks before finishing:
```bash
pnpm build
pnpm typecheck
pnpm test:arch
pnpm test
pnpm test:e2e
```
If your change introduces a new architectural trade-off or modifies a cross-package contract, add a new ADR file under `docs/adr/00X-<title>.md`.
