---
name: verify-and-deploy
description: Playbook for running L0-L3 verification gates, configuring runtime policies and approval webhooks, hot-reloading into the Unified Gateway, or shipping isolated Docker/K8s deployments.
---

# Skill: Verify & Deploy Connectors (`verify-and-deploy`)

## 1. Run Full Verification Pyramid
```bash
# Static contract + zero-secret scan + offline sanitized trace replay & fault injection
pnpm traceforge verify <appId> --tier L0,L1 --json

# Live read-only smoke (write/destructive tools are engine-hard-blocked)
pnpm traceforge verify <appId> --tier L2 --json

# Safe write dry-run validation (zero upstream mutation)
pnpm traceforge verify <appId> --tier L3 --dry-run --json
```
Only run live L3 against a dedicated staging/sandbox environment:
```bash
pnpm traceforge verify <appId> --tier L3 --allow-write-env staging --confirm-token <approved-token> --json
```

## 2. Configure Governance Policies
- By default, TraceForge Gateway enforces:
  - `read` -> `allow` (120 req/min, 32KB response budget)
  - `write` -> `allow` (30 req/min, full audit trail)
  - `destructive` -> `require_approval` (queues ticket in Web Console + optional webhook)
- Override per-connector or per-tool rules via `PUT /admin/api/policies`.
- Set `TRACEFORGE_APPROVAL_WEBHOOK_URL` to route approval notifications to DingTalk/Feishu/Slack.

## 3. Deployment Modes

### Option A: Unified Multi-App Gateway (Recommended Default)
1. Build the connector: `pnpm --filter @traceforge/connector-<appId> build`
2. Trigger zero-downtime hot reload:
   ```bash
   curl -X POST http://127.0.0.1:4780/admin/api/connectors/reload
   ```
3. Or launch with Docker Compose:
   ```bash
   docker compose -f deploy/docker-compose.yml up -d --build
   ```

### Option B: Standalone Isolated Single-App Container
1. Export OpenAPI 3.1, standalone TypeScript SDK, and MCP client config:
   ```bash
   pnpm traceforge deploy bundle <appId> --json
   ```
2. Build isolated container image:
   ```bash
   docker build -f deploy/Dockerfile.connector --build-arg CONNECTOR_ID=<appId> -t traceforge-<appId>:latest .
   ```

### Option C: Local Coding Agent Stdio MCP
Add to your internal Agent / Cursor / Claude Desktop MCP config:
```json
{
  "mcpServers": {
    "traceforge": {
      "command": "node",
      "args": ["packages/cli/dist/bin.js", "mcp"]
    }
  }
}
```
