# ADR-002: Mandatory Redact-First Security Boundary

## Status
Accepted

## Context
Sniffed traffic from corporate internal apps contains real session cookies, JWTs, CSRF tokens, passwords, and employee PII. Feeding raw HAR/Playwright traces directly into LLMs or committing them as test fixtures creates severe data-leakage risk.

## Decision
1. `@traceforge/capture` writes raw captures ONLY inside gitignored `.traceforge/raw/` with `0600` POSIX permissions and path-traversal protection.
2. `@traceforge/redactor` is mandatory before analysis or fixture creation. It replaces raw secrets with deterministic typed placeholders (`{{SECRET:kind_n}}`) so identical values across responses and requests preserve auth linkages (e.g. `Set-Cookie: nd_csrf` -> `X-CSRF-Token`) while stripping real values and PII.
3. Only `SanitizedTraceBundle` enters `@traceforge/analyzer`, LLM adapters, or `connectors/<appId>/fixtures/sanitized.trace.json`.
4. Static secret scans in L0 verification and `tests/architecture/fitness.test.ts` fail builds if raw JWTs, Bearer tokens, private keys, or `.raw.json` files appear in tracked code.

## Consequences
- Agents can reverse-engineer complex corporate auth flows (including CSRF & dynamic JS signers) with zero exposure to live credentials.
