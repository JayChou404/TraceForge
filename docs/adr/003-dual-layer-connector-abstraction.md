# ADR-003: Dual-Layer Connector Abstraction & DesktopDriver Contract

## Status
Accepted

## Context
Raw 1:1 HTTP APIs captured from enterprise web apps are noisy, fragmented across multiple calls, and return bloated UI payloads that degrade LLM tool selection and blow up context windows. Meanwhile, some legacy Windows desktop apps expose no HTTP layer at all.

## Decision
1. Split every Connector into two strict layers:
   - **Layer 1 (`defineOperation`)**: 1:1 typed mapping of upstream HTTP endpoints with strict Zod input/output validation, retries, and auth injection.
   - **Layer 2 (`defineTool`)**: Semantic, intent-level Agent Tools that orchestrate one or more Layer 1 operations, enforce mandatory `riskLevel` (`read` | `write` | `destructive`), support `dryRun` for mutations, and apply **Context-Budget Response Shaping** (`maxItems`, `maxBytes`, `omitFields`, `pickFields`).
2. Reserve a typed `DesktopDriverAdapter` contract and registry inside `@traceforge/connector-sdk` so Windows UIA / WinAppDriver / PowerShell bridges can plug into Layer 2 tools without altering Core or Gateway.

## Consequences
- Calling Agents see concise, reliable, risk-annotated tools across MCP, OpenAPI/REST, and CLI, while engineers retain clean 1:1 upstream testability.
