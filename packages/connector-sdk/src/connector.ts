import type { CustomSignerHook } from '@traceforge/auth-runtime';
import {
  type ConnectorManifest,
  ConnectorManifestSchema,
  ErrorCodes,
  type OperationMetadata,
  type ToolMetadata,
  TraceForgeError,
} from '@traceforge/core';
import { getOperationMetadata, type OperationDefinition } from './operation.js';
import { getToolMetadata, type ToolDefinition } from './tool.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyOperationDefinition = OperationDefinition<any, any>;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyToolDefinition = ToolDefinition<any, any>;

export interface ConnectorDefinition {
  readonly manifest: ConnectorManifest;
  readonly operations: readonly AnyOperationDefinition[];
  readonly tools: readonly AnyToolDefinition[];
  readonly customSigner?: CustomSignerHook;
  getOperation(id: string): AnyOperationDefinition | undefined;
  getTool(name: string): AnyToolDefinition | undefined;
  describe(): ConnectorDescriptor;
}

export interface ConnectorDescriptor {
  manifest: ConnectorManifest;
  operations: OperationMetadata[];
  tools: ToolMetadata[];
}

export interface DefineConnectorConfig {
  manifest: ConnectorManifest;
  operations: AnyOperationDefinition[];
  tools: AnyToolDefinition[];
  customSigner?: CustomSignerHook;
}

/**
 * Canonical builder for a TraceForge Connector.
 * Validates manifest invariants, enforces unique operation/tool identifiers,
 * and produces a portable ConnectorDefinition consumable by MCP, OpenAPI/REST, CLI, Verifier, and Gateway.
 */
export function defineConnector(config: DefineConnectorConfig): ConnectorDefinition {
  const manifest = ConnectorManifestSchema.parse(config.manifest);

  const opMap = new Map<string, AnyOperationDefinition>();
  for (const op of config.operations) {
    if (opMap.has(op.id)) {
      throw new TraceForgeError({
        code: ErrorCodes.INVALID_CONFIGURATION,
        message: `Duplicate operation id "${op.id}" in connector "${manifest.id}"`,
        recoverable: true,
      });
    }
    opMap.set(op.id, op);
  }

  const toolMap = new Map<string, AnyToolDefinition>();
  for (const tool of config.tools) {
    if (toolMap.has(tool.name)) {
      throw new TraceForgeError({
        code: ErrorCodes.INVALID_CONFIGURATION,
        message: `Duplicate tool name "${tool.name}" in connector "${manifest.id}"`,
        recoverable: true,
      });
    }
    toolMap.set(tool.name, tool);
  }

  return {
    manifest,
    operations: Object.freeze([...config.operations]),
    tools: Object.freeze([...config.tools]),
    customSigner: config.customSigner,
    getOperation: (id) => opMap.get(id),
    getTool: (name) => toolMap.get(name),
    describe(): ConnectorDescriptor {
      return {
        manifest,
        operations: config.operations.map(getOperationMetadata),
        tools: config.tools.map(getToolMetadata),
      };
    },
  };
}
