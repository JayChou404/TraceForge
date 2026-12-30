# ADR-006: Unified Multi-Protocol Gateway, Approval Policy & Embedded Console

## Status
Accepted

## Context
Enterprise teams need one operational control plane to expose dozens of forged internal apps across heterogeneous Agent platforms (MCP clients, OpenAPI/REST function-calling frameworks, CLI coding agents) while governing dangerous mutations with human oversight and audit logs.

## Decision
1. Compile every canonical `ConnectorDefinition` into three surfaces via `@traceforge/exporters`: MCP Server (Streamable HTTP + stdio), OpenAPI 3.1 + REST API, and CLI / generated TS SDK.
2. Route all invocations through a single `GatewayExecutor` enforcing `PolicyEngine` (specificity precedence + sliding-window rate limits), encrypted `ApprovalTicket` creation on `require_approval` (default for all `destructive` tools) with optional Webhook notifications, and persistent SQLite Audit Logs.
3. Host the React 19 Web Admin Console directly from `@traceforge/gateway` on one port, while retaining `deploy/Dockerfile.connector` for apps requiring standalone container isolation.

## Consequences
- Zero drift between MCP, REST, CLI, and Playground behaviors: every invocation obeys the exact same policy, identity scope, approval gate, and audit trail.
