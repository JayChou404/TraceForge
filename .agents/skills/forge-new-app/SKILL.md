---
name: forge-new-app
description: End-to-end deterministic playbook for forging any enterprise web app or Windows desktop/Electron client into a verified TraceForge Connector exposing MCP, OpenAPI/REST, and CLI/SDK.
---

# Skill: Forge a New App Connector (`forge-new-app`)

Use this playbook to autonomously encapsulate an internal enterprise application (Web SPA, traditional MPA, Electron/WebView2 desktop app, or Windows native desktop client) into a verified Connector under `connectors/<appId>/`.

## Prerequisites
- Choose a kebab-case `<appId>` (e.g. `jira-internal`, `oa-portal`, `erp-win-client`).
- Run `pnpm traceforge doctor --json` to confirm environment readiness.

## Deterministic 8-Step Loop

### Step 1: Initialize Persistent Pipeline
```bash
pnpm traceforge pipeline init <appId> --base-url <https://target.corp> --json
```
> If resuming after context compaction, run `pnpm traceforge pipeline status <appId> --json` and continue from `next.command`.

### Step 2: Capture Raw Traffic (Pick Source by App Type)
- **Web App (automated Playwright)**:
  ```bash
  pnpm traceforge capture <appId> --source playwright --url <https://target.corp> --json
  ```
- **Already-Logged-In Browser / Corporate SSO / MFA**:
  - Launch Chrome/Edge with `--remote-debugging-port=9222` (or use `--source persistent-profile --user-data-dir .traceforge/sessions/<appId>`):
  ```bash
  pnpm traceforge capture <appId> --source cdp --cdp-url http://127.0.0.1:9222 --url <https://target.corp> --json
  ```
- **Windows Electron / WebView2 Desktop App**:
  - Launch the `.exe` with `--remote-debugging-port=9222` and attach:
  ```bash
  pnpm traceforge capture <appId> --source electron-cdp --cdp-url http://127.0.0.1:9222 --url <https://api.target.corp> --json
  ```
- **Windows Native Desktop App (.NET / WPF / Win32 / Qt)**:
  - For HTTP traffic: `pnpm traceforge capture <appId> --source desktop-proxy --url <http://api.target.corp> --proxy-port 8899 --wait-ms 30000 --json`
  - For HTTPS traffic: record with mitmproxy / Fiddler / Charles, export HAR 1.2, then run:
  ```bash
  pnpm traceforge capture <appId> --source har --file <export.har> --json
  ```
- **Existing cURL or OpenAPI/Swagger**:
  ```bash
  pnpm traceforge capture <appId> --source curl --file <requests.sh> --json
  pnpm traceforge capture <appId> --source openapi --file <spec.json> --json
  ```

### Step 3: Mandatory Redact-First Scrubbing
```bash
pnpm traceforge redact <appId> --json
```
Inspect ONLY the returned `authTopology` and `.traceforge/artifacts/<appId>/sanitized.trace.json`:
- Check `detectedStrategies` (`cookie-csrf`, `bearer-jwt`, `api-key`, `oauth2-oidc`, `browser-session-mfa`, `custom-signer`).
- Check `suspectedDynamicSigners`: if non-empty, you MUST verify the frontend signing algorithm and refine `src/auth.ts`.

### Step 4: Analyze & Blueprint
```bash
pnpm traceforge analyze <appId> --llm auto --json
```
Review `.traceforge/artifacts/<appId>/analysis.report.json` to verify:
- Telemetry/static noise was filtered out.
- Dynamic path segments are normalized (`:ticketId`, `:id`).
- Pagination style and bloated UI fields (`suggestedOmitFields`) are captured.

### Step 5: Scaffold Dual-Layer Connector
```bash
pnpm traceforge scaffold <appId> --app-kind <web|windows-desktop|electron|hybrid> --json
```

### Step 6: Refine Dual-Layer Ergonomics (Agent Value-Add)
Edit `connectors/<appId>/src/`:
1. **`manifest.ts`**: Confirm `baseUrl`, `appKind`, `defaultHeaders` (e.g. desktop client `User-Agent`), `auth` paths (`loginPath`, `refreshPath`, `healthCheckPath`, `csrfCookieName`, `csrfHeaderName`), and `identityModes` (`operator`, `per-user`, `service-account`).
2. **`auth.ts`**: If dynamic signing is required, verify `buildCanonicalString` in `customSigner`.
3. **`operations.ts` (Layer 1)**: Tighten Zod schemas, path/query mappings, and `requiresCustomSigner` flags.
4. **`tools.ts` (Layer 2)**:
   - Combine chatty multi-call workflows into semantic intent-level tools (e.g., `get_ticket_full_context` fetching ticket + comments in one call).
   - Ensure every tool has a clear LLM-facing `description` (>= 12 chars), accurate `riskLevel` (`read` | `write` | `destructive`), `supportsDryRun: true` for mutating tools, and `responseBudget` (`maxItems`, `maxBytes`, `omitFields`).

### Step 7: Build & Run 4-Tier Verification
```bash
pnpm --filter @traceforge/connector-<appId> build
pnpm traceforge verify <appId> --tier L0,L1 --json
```
Configure encrypted Vault credentials (never in source code!):
```bash
pnpm traceforge auth set <appId> --strategy <strategy> --secret key=value --json
# Or for MFA/QR apps:
pnpm traceforge auth mfa-bootstrap <appId> --url <https://target.corp/login> --json
```
Run live read-only smoke + L3 dry-run:
```bash
pnpm traceforge verify <appId> --tier L2,L3 --dry-run --json
```

### Step 8: Register & Verify Surfaces
- Run `pnpm test:arch` to confirm zero architectural/security violations.
- Hot-reload into Gateway (`POST /admin/api/connectors/reload`) or run `pnpm traceforge serve`.
- Confirm tool discovery across MCP (`/mcp/<appId>`), OpenAPI (`/api/v1/apps/<appId>/openapi.json`), and CLI (`pnpm traceforge invoke <appId> <readTool> --json`).
