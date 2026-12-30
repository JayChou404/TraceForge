# ADR-004: Multi-Scope Auth Runtime, Encrypted Vault & Intranet Transport

## Status
Accepted

## Context
Enterprise web and Windows desktop applications use heterogeneous authentication (Cookie+CSRF, short-lived JWT with refresh, OAuth2/OIDC, human-scanned MFA/QR browser sessions, frontend JS HMAC request signers) behind corporate proxies, custom Root CAs, or mTLS, and require strict separation between operator credentials, per-user sessions, and service accounts.

## Decision
1. Store all credentials in `SecretVaultAdapter` (default: embedded SQLite + AES-256-GCM encryption keyed by `TRACEFORGE_MASTER_KEY`, with registry interfaces for HashiCorp Vault / KMS).
2. Key every credential by `(connectorId, scope, subjectId)` and forbid `"default"` fallback when `scope === 'per-user'`.
3. Provide a composable `CompositeAuthRuntime` supporting single-flight concurrency-safe 401/403 refresh, MFA browser session persistence/probing (`browser-session-mfa`), and `CustomSignerHook` executed last in the auth chain.
4. Route outbound traffic through `IntranetHttpTransport` (`undici`) supporting HTTP/HTTPS proxies, `NO_PROXY`, custom Root CA PEMs, and mTLS client certificates.
5. Enforce an outbound Secret Leak Guard checking every Operation response against known vault secrets for that connector.

## Consequences
- Complex corporate apps authenticate reliably without leaking secrets into LLM context windows or risking cross-user privilege escalation.
