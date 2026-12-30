---
name: debug-auth-drift
description: Systematic playbook for diagnosing and repairing broken auth (401/403), expired MFA browser sessions, rotated CSRF tokens, changed frontend JS signers, or upstream API schema drift.
---

# Skill: Debug Auth Failures & Upstream API Drift (`debug-auth-drift`)

Use this playbook whenever a deployed Connector starts returning `AUTH_FAILED`, `AUTH_EXPIRED`, `MFA_REAUTH_REQUIRED`, `SIGNER_FAILED`, or `SCHEMA_DRIFT_DETECTED`.

## Step 1: Run Non-Destructive Auth Health Probe
```bash
pnpm traceforge auth check <appId> --json
```
Interpret the status:
- **`mfa_required`**: Corporate SSO/MFA session expired. Trigger semi-automatic re-authentication:
  - CLI: `pnpm traceforge auth mfa-bootstrap <appId> --url <loginUrl>`
  - Or notify operator to click **Probe / Re-authenticate** in Web Console -> Vault & Auth.
- **`expired`**: Refresh token or login credentials rotated. Update Vault via `pnpm traceforge auth set <appId> ...` (NEVER hardcode secrets in `connectors/<appId>`).
- **`healthy` yet a specific tool returns 403**: Likely missing CSRF header or changed dynamic JS signature! Proceed to Step 2.

## Step 2: Re-Capture & Run Drift Detection
1. Capture a fresh trace exercising the failing flow:
   ```bash
   pnpm traceforge capture <appId> --source <playwright|cdp|har> ... --json
   pnpm traceforge redact <appId> --json
   pnpm traceforge analyze <appId> --llm off --json
   ```
2. Compare `authTopology` and `endpoints` in `.traceforge/artifacts/<appId>/analysis.report.json` against `connectors/<appId>/src/manifest.ts`, `auth.ts`, and `operations.ts` (or invoke `detectConnectorDrift(connector, latestReport)` from `@traceforge/pipeline`).

## Step 3: Diagnose Root Cause & Patch
- **CSRF Mismatch**: Verify `manifest.auth.csrfCookieName` and `manifest.auth.csrfHeaderName` match `authTopology.csrfBindings`.
- **Dynamic JS Signer Changed**: Inspect `authTopology.suspectedDynamicSigners` and update `connectors/<appId>/src/auth.ts` (`CustomSignerHook`).
- **Schema Drift (`SCHEMA_DRIFT_DETECTED`)**: Compare Zod error `details.issues` against the new sanitized response body in `fixtures/sanitized.trace.json`; update `operations.ts` `outputSchema` and copy the refreshed sanitized bundle to `connectors/<appId>/fixtures/sanitized.trace.json`.

## Step 4: Verify Repair Safely
```bash
pnpm --filter @traceforge/connector-<appId> build
pnpm traceforge verify <appId> --tier L0,L1,L2 --json
pnpm test:arch
```
Then hot-reload the running Gateway via `POST /admin/api/connectors/reload`.
