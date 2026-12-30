import path from 'node:path';
import { SqliteStateStore } from './sqlite/store.js';
import { LocalEncryptedVault } from './vault/local-vault.js';

export * from './interfaces.js';
export * from './sqlite/schema.js';
export * from './sqlite/store.js';
export * from './vault/crypto.js';
export * from './vault/local-vault.js';
export * from './adapters/registry.js';

export interface LocalStorageRuntime {
  store: SqliteStateStore;
  vault: LocalEncryptedVault;
  close(): void;
}

export function createLocalStorageRuntime(options?: {
  dataDir?: string;
  vaultDir?: string;
  dbPath?: string;
  masterKey?: string;
}): LocalStorageRuntime {
  const dataDir = options?.dataDir ?? process.env.TRACEFORGE_DATA_DIR ?? '.traceforge/data';
  const vaultDir = options?.vaultDir ?? process.env.TRACEFORGE_VAULT_DIR ?? '.traceforge/vault';
  const dbPath = options?.dbPath ?? path.join(dataDir, 'traceforge.sqlite');

  const store = new SqliteStateStore(dbPath);
  const vault = new LocalEncryptedVault({
    db: store.db,
    vaultDir,
    masterKey: options?.masterKey,
  });

  return {
    store,
    vault,
    close: () => store.close(),
  };
}
