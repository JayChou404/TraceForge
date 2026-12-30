import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ConnectorDefinition } from '@traceforge/connector-sdk';
import { ErrorCodes, TraceForgeError } from '@traceforge/core';

export interface RegisteredConnectorEntry {
  connector: ConnectorDefinition;
  sourcePath?: string;
  loadedAt: string;
}

export interface ConnectorReloadReport {
  loaded: string[];
  failed: Array<{ dir: string; error: string }>;
}

/**
 * Dynamic hot-pluggable registry of TraceForge Connectors.
 * Supports both programmatic registration and cross-platform ESM loading from `connectors/*`
 * (using pathToFileURL for full Windows & Linux compatibility).
 */
export class ConnectorRegistry {
  private readonly entries = new Map<string, RegisteredConnectorEntry>();
  private connectorsDir?: string;

  constructor(options?: { connectorsDir?: string; initialConnectors?: ConnectorDefinition[] }) {
    this.connectorsDir = options?.connectorsDir;
    for (const c of options?.initialConnectors ?? []) {
      this.register(c);
    }
  }

  register(connector: ConnectorDefinition, sourcePath?: string): void {
    this.entries.set(connector.manifest.id, {
      connector,
      sourcePath,
      loadedAt: new Date().toISOString(),
    });
  }

  unregister(connectorId: string): boolean {
    return this.entries.delete(connectorId);
  }

  get(connectorId: string): ConnectorDefinition | undefined {
    return this.entries.get(connectorId)?.connector;
  }

  getEntry(connectorId: string): RegisteredConnectorEntry | undefined {
    return this.entries.get(connectorId);
  }

  list(): ConnectorDefinition[] {
    return [...this.entries.values()].map((e) => e.connector);
  }

  listEntries(): RegisteredConnectorEntry[] {
    return [...this.entries.values()];
  }

  async loadConnectorFromDir(connectorDir: string): Promise<ConnectorDefinition> {
    const distEntry = path.join(connectorDir, 'dist', 'index.js');
    const srcEntry = path.join(connectorDir, 'src', 'index.ts');
    const targetPath = fs.existsSync(distEntry)
      ? distEntry
      : fs.existsSync(srcEntry)
        ? srcEntry
        : null;

    if (!targetPath) {
      throw new TraceForgeError({
        code: ErrorCodes.CONNECTOR_LOAD_FAILED,
        message: `No dist/index.js or src/index.ts found in ${connectorDir}`,
        recoverable: true,
        recoveryHints: ['Build the connector first (pnpm build) or scaffold src/index.ts.'],
      });
    }

    // Cache-busting query string allows genuine hot reload in Node ESM
    const moduleUrl = `${pathToFileURL(path.resolve(targetPath)).href}?t=${Date.now()}`;
    const mod = (await import(moduleUrl)) as {
      connector?: ConnectorDefinition;
      default?: ConnectorDefinition;
    };
    const connector = mod.connector ?? mod.default;
    if (!connector || !connector.manifest || !Array.isArray(connector.tools)) {
      throw new TraceForgeError({
        code: ErrorCodes.CONNECTOR_LOAD_FAILED,
        message: `Module ${targetPath} does not export a valid ConnectorDefinition as "connector" or default.`,
        recoverable: true,
      });
    }

    this.register(connector, connectorDir);
    return connector;
  }

  async reloadFromDisk(overrideDir?: string): Promise<ConnectorReloadReport> {
    const dir = overrideDir ?? this.connectorsDir;
    const report: ConnectorReloadReport = { loaded: [], failed: [] };
    if (!dir || !fs.existsSync(dir)) return report;

    const subdirs = fs
      .readdirSync(dir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && !d.name.startsWith('_') && !d.name.startsWith('.'));

    for (const sub of subdirs) {
      const fullDir = path.join(dir, sub.name);
      try {
        const loaded = await this.loadConnectorFromDir(fullDir);
        report.loaded.push(loaded.manifest.id);
      } catch (err) {
        report.failed.push({
          dir: sub.name,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return report;
  }
}
