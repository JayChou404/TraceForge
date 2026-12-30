import { z } from 'zod';
import { defineConnector, defineOperation, defineTool } from '@traceforge/connector-sdk';
import type { ConnectorManifest } from '@traceforge/core';

/**
 * Golden reference template illustrating TraceForge's Dual-Layer Connector pattern:
 * - Layer 1 (Operations): 1:1 typed mapping of upstream HTTP endpoints with strict Zod contracts.
 * - Layer 2 (Agent Tools): Intent-oriented, risk-annotated tools with Context-Budget Response Shaping.
 */
export const manifest: ConnectorManifest = {
  id: 'example-template',
  name: 'Example Template App',
  version: '0.1.0',
  description: 'Reference template demonstrating dual-layer TraceForge connector authoring.',
  appKind: 'web',
  baseUrl: 'https://internal-app.example.local',
  defaultHeaders: {},
  tags: ['template'],
  owner: 'platform-team',
  auth: {
    strategies: ['bearer-jwt'],
    identityModes: ['operator', 'per-user'],
    defaultIdentityMode: 'operator',
    healthCheckPath: '/api/health',
    requiresCustomSigner: false,
    mfaSupported: false,
  },
};

const listItemsOp = defineOperation({
  id: 'listItems',
  method: 'GET',
  pathTemplate: '/api/items',
  summary: 'List items from upstream application',
  inputSchema: z.object({
    limit: z.number().int().min(1).max(100).optional(),
  }),
  outputSchema: z.object({
    items: z.array(z.object({ id: z.string(), title: z.string() }).passthrough()),
  }),
});

const listItemsTool = defineTool({
  name: 'list_items',
  description: 'List items from the Example Template App with automatic response size protection.',
  riskLevel: 'read',
  idempotent: true,
  supportsDryRun: false,
  operationsUsed: ['listItems'],
  responseBudget: {
    maxBytes: 16_384,
    maxItems: 20,
    omitFields: ['_uiMeta', 'internalDebug'],
  },
  inputSchema: listItemsOp.inputSchema,
  outputSchema: z.unknown(),
  async handler(input, ctx) {
    return ctx.callOperation(listItemsOp, input);
  },
});

export const connector = defineConnector({
  manifest,
  operations: [listItemsOp],
  tools: [listItemsTool],
});

export default connector;
