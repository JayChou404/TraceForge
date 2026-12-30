import { ErrorCodes, TraceForgeError } from '@traceforge/core';
import type { SecretVaultAdapter, StateStoreAdapter } from '../interfaces.js';

export type StateStoreFactory = (config: Record<string, unknown>) => StateStoreAdapter;
export type VaultFactory = (config: Record<string, unknown>) => SecretVaultAdapter;

const stateStoreRegistry = new Map<string, StateStoreFactory>();
const vaultRegistry = new Map<string, VaultFactory>();

/**
 * Extension point for enterprise storage backends (e.g. PostgreSQL via Drizzle pg-core).
 * Future framework-evolution agents register custom drivers here without altering gateway/CLI code.
 */
export function registerStateStoreBackend(name: string, factory: StateStoreFactory): void {
  stateStoreRegistry.set(name, factory);
}

/**
 * Extension point for enterprise secret vaults (e.g. HashiCorp Vault, AWS KMS, Aliyun KMS).
 */
export function registerVaultBackend(name: string, factory: VaultFactory): void {
  vaultRegistry.set(name, factory);
}

export function createRegisteredStateStore(
  name: string,
  config: Record<string, unknown>,
): StateStoreAdapter {
  const factory = stateStoreRegistry.get(name);
  if (!factory) {
    throw new TraceForgeError({
      code: ErrorCodes.INVALID_CONFIGURATION,
      message: `State store backend "${name}" is not registered.`,
      recoverable: true,
      recoveryHints: [
        'Use the default embedded "sqlite" backend, or register a custom backend (e.g. "postgres") via registerStateStoreBackend().',
        'See .agents/skills/evolve-framework/SKILL.md for the StorageAdapter extension guide.',
      ],
    });
  }
  return factory(config);
}

export function createRegisteredVault(
  name: string,
  config: Record<string, unknown>,
): SecretVaultAdapter {
  const factory = vaultRegistry.get(name);
  if (!factory) {
    throw new TraceForgeError({
      code: ErrorCodes.INVALID_CONFIGURATION,
      message: `Secret vault backend "${name}" is not registered.`,
      recoverable: true,
      recoveryHints: [
        'Use the default "local-aes256" vault, or register a HashiCorp Vault / KMS backend via registerVaultBackend().',
      ],
    });
  }
  return factory(config);
}
