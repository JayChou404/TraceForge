# TraceForge Architecture Guide

TraceForge is an **Agent-Native Engineering Framework** designed to turn corporate internal web applications and Windows desktop/Electron clients into high-quality, policy-governed Agent interfaces (**MCP Streamable HTTP + stdio**, **OpenAPI 3.1 / REST**, and **CLI / Typed TS SDK**).

## System Lifecycle

1. **Multi-Source Capture (`@traceforge/capture`)**
   - Automated Playwright/CDP browser capture (auto-detects Linux/macOS/Windows Chrome & Edge)
   - CDP attach to already logged-in Chrome/Edge or Windows **Electron/WebView2** desktop apps
   - Persistent browser profiles for SSO/MFA retention
   - Built-in local HTTP **Desktop Proxy** recorder + HAR 1.2 ingestion (Charles / Fiddler / mitmproxy / DevTools), cURL, and OpenAPI import
   - Raw captures are strictly written to gitignored `.traceforge/raw/` (`0600`).

2. **Mandatory Redact-First Security Boundary (`@traceforge/redactor`)**
   - Transforms `RawCapture` -> `SanitizedTraceBundle` using deterministic typed placeholders (`{{SECRET:bearer_jwt_1}}`, `{{SECRET:csrf_token_1}}`, etc.) so cross-request auth linkages remain intact without exposing raw secrets or PII.
   - Extracts the **Auth Flow Topology Graph** (login endpoints, refresh endpoints, CSRF cookie-to-header bindings, session cookies, and suspected frontend dynamic JS signature headers).

3. **Dual-Mode Analysis (`@traceforge/analyzer`)**
   - Deterministic engine removes static assets, CORS preflights, telemetry beacons, and heartbeat polls; clusters parameterized URLs (`/api/tickets/:ticketId`); merges multi-sample JSON Schemas; detects pagination and bloated UI fields.
   - Optional pluggable **OpenAI-Compatible** and **Anthropic-Compatible** LLM adapters refine semantic tool names and groupings; runs 100% deterministically when unconfigured (ideal for Coding Agents).

4. **Pluggable Auth Runtime & Encrypted Vault (`@traceforge/auth-runtime` + `@traceforge/storage`)**
   - Supports `operator`, `per-user` (strict isolation, zero cross-user fallback), and `service-account` scopes.
   - Strategies: `none`, `api-key`, `bearer-jwt` (single-flight refresh lock), `cookie-csrf`, `oauth2-oidc`, `browser-session-mfa` (semi-auto QR/MFA keepalive & health probes), and `custom-signer` (`CustomSignerHook` for JS HMAC/nonce headers).
   - Intranet transport built on `undici` supporting corporate HTTP/HTTPS proxies, `NO_PROXY`, custom Root CA certificates, and mutual TLS (mTLS).
   - Default embedded SQLite (`Drizzle ORM`) + AES-256-GCM local Vault, with pluggable adapter registries for PostgreSQL and HashiCorp Vault / KMS.

5. **Dual-Layer Connector SDK (`@traceforge/connector-sdk`)**
   - **Layer 1 (`defineOperation`)**: 1:1 typed upstream HTTP endpoints with Zod contracts, retries, auth injection, schema drift detection, and outbound secret-leak guards.
   - **Layer 2 (`defineTool`)**: Intent-level Agent tools with mandatory `riskLevel` (`read` | `write` | `destructive`), `supportsDryRun`, multi-step orchestration, and **Context-Budget Response Shaping** (`maxItems`, `maxBytes`, `omitFields`, `pickFields`).
   - **Layer 3 Extension Hook (`DesktopDriverAdapter`)**: Reserved typed extension contract for future Windows UIA / WinAppDriver / PowerShell native GUI drivers.

6. **4-Tier Anti-Corruption Verification (`@traceforge/verifier`)**
   - **L0**: Static manifest, tool risk annotations, schema compilation, zero raw secrets scan.
   - **L1**: Offline sanitized trace replay server + fault injection (`401` refresh retry, `429` backoff retry, secret-leak guard assertion, dry-run zero-side-effect check).
   - **L2**: Live read-only smoke test (write/destructive tools engine-hard-blocked).
   - **L3**: Controlled write verification (defaults strictly to dry-run; live write requires explicit `--allow-write-env` + `--confirm-token` + optional cleanup hook).

7. **Unified Gateway, Governance & Web Admin Console (`@traceforge/gateway` + `@traceforge/exporters` + `@traceforge/console`)**
   - Hot-pluggable connector registry serving MCP Streamable HTTP (`/mcp`, `/mcp/:id`), OpenAPI 3.1 (`/openapi.json`), REST (`/api/v1/apps/:id/tools/:tool`), generated TS SDKs (`/api/v1/apps/:id/sdk.ts`), and the embedded React 19 Web Console UI on a single port.
   - Policy Engine + Sliding-Window Rate Limiter + Async Approval Ticket Queue (with optional Webhook notifications) + Persistent Audit Trail.
