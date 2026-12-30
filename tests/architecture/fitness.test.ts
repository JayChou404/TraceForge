import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanTextForRawSecrets } from '../../packages/redactor/dist/index.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');

const ALLOWED_PACKAGE_DEPS: Record<string, string[]> = {
  '@traceforge/core': [],
  '@traceforge/storage': ['@traceforge/core'],
  '@traceforge/redactor': ['@traceforge/core'],
  '@traceforge/capture': ['@traceforge/core'],
  '@traceforge/analyzer': ['@traceforge/core'],
  '@traceforge/auth-runtime': ['@traceforge/core', '@traceforge/storage'],
  '@traceforge/connector-sdk': ['@traceforge/core', '@traceforge/storage', '@traceforge/auth-runtime'],
  '@traceforge/exporters': ['@traceforge/core', '@traceforge/connector-sdk'],
  '@traceforge/verifier': [
    '@traceforge/core',
    '@traceforge/storage',
    '@traceforge/redactor',
    '@traceforge/auth-runtime',
    '@traceforge/connector-sdk',
  ],
  '@traceforge/pipeline': [
    '@traceforge/core',
    '@traceforge/storage',
    '@traceforge/capture',
    '@traceforge/redactor',
    '@traceforge/analyzer',
    '@traceforge/connector-sdk',
    '@traceforge/verifier',
  ],
  '@traceforge/gateway': [
    '@traceforge/core',
    '@traceforge/storage',
    '@traceforge/redactor',
    '@traceforge/auth-runtime',
    '@traceforge/connector-sdk',
    '@traceforge/exporters',
  ],
  '@traceforge/cli': [
    '@traceforge/core',
    '@traceforge/storage',
    '@traceforge/capture',
    '@traceforge/redactor',
    '@traceforge/analyzer',
    '@traceforge/auth-runtime',
    '@traceforge/connector-sdk',
    '@traceforge/exporters',
    '@traceforge/verifier',
    '@traceforge/pipeline',
    '@traceforge/gateway',
  ],
  '@traceforge/console': [],
};

const ALLOWED_CONNECTOR_DEPS = new Set([
  '@traceforge/core',
  '@traceforge/connector-sdk',
  '@traceforge/auth-runtime',
]);

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', 'dist', '.git', '.traceforge'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

describe('TraceForge Architecture Fitness Guardrails', () => {
  it('enforces strict unidirectional dependency DAG across all packages/*', () => {
    const packagesDir = path.join(REPO_ROOT, 'packages');
    const pkgDirs = fs
      .readdirSync(packagesDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => path.join(packagesDir, d.name));

    const graph = new Map<string, string[]>();

    for (const dir of pkgDirs) {
      const pkgJsonPath = path.join(dir, 'package.json');
      if (!fs.existsSync(pkgJsonPath)) continue;
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
        name: string;
        dependencies?: Record<string, string>;
      };
      const internalDeps = Object.keys(pkg.dependencies ?? {}).filter((d) =>
        d.startsWith('@traceforge/'),
      );
      graph.set(pkg.name, internalDeps);

      const allowed = ALLOWED_PACKAGE_DEPS[pkg.name];
      expect(allowed, `Package ${pkg.name} must be registered in ALLOWED_PACKAGE_DEPS`).toBeDefined();
      for (const dep of internalDeps) {
        expect(
          allowed,
          `Illegal workspace dependency: ${pkg.name} -> ${dep} violates unidirectional DAG (ADR-001)`,
        ).toContain(dep);
      }
    }

    // Cycle detection via DFS
    const visiting = new Set<string>();
    const visited = new Set<string>();
    const dfs = (node: string) => {
      expect(visiting.has(node), `Circular dependency detected at ${node}`).toBe(false);
      if (visited.has(node)) return;
      visiting.add(node);
      for (const next of graph.get(node) ?? []) dfs(next);
      visiting.delete(node);
      visited.add(node);
    };
    for (const node of graph.keys()) dfs(node);
  });

  it('guarantees @traceforge/core has ZERO Node I/O imports', () => {
    const coreSrc = path.join(REPO_ROOT, 'packages', 'core', 'src');
    const forbidden = /from\s+['"](node:)?(fs|http|https|net|tls|crypto|child_process|path|os)['"]/;
    for (const file of walkFiles(coreSrc)) {
      if (!file.endsWith('.ts')) continue;
      const content = fs.readFileSync(file, 'utf8');
      expect(
        forbidden.test(content),
        `ADR-001 violation: @traceforge/core file ${path.relative(REPO_ROOT, file)} imports Node I/O`,
      ).toBe(false);
    }
  });

  it('enforces connector dependency isolation in connectors/*', () => {
    const connectorsDir = path.join(REPO_ROOT, 'connectors');
    if (!fs.existsSync(connectorsDir)) return;
    for (const entry of fs.readdirSync(connectorsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const pkgPath = path.join(connectorsDir, entry.name, 'package.json');
      if (!fs.existsSync(pkgPath)) continue;
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
        name: string;
        dependencies?: Record<string, string>;
      };
      const internalDeps = Object.keys(pkg.dependencies ?? {}).filter((d) =>
        d.startsWith('@traceforge/'),
      );
      for (const dep of internalDeps) {
        expect(
          ALLOWED_CONNECTOR_DEPS.has(dep),
          `Connector ${pkg.name} may not import ${dep}`,
        ).toBe(true);
      }
    }
  });

  it('ensures zero raw captures (.raw.json) or raw secrets exist in packages/ and connectors/', () => {
    for (const folder of ['packages', 'connectors']) {
      const files = walkFiles(path.join(REPO_ROOT, folder));
      for (const file of files) {
        expect(file.endsWith('.raw.json'), `Raw capture committed at ${file}`).toBe(false);
        if (!/\.(ts|tsx|json)$/.test(file)) continue;
        const content = fs.readFileSync(file, 'utf8');
        const findings = scanTextForRawSecrets(content);
        expect(
          findings,
          `Potential raw secret found in ${path.relative(REPO_ROOT, file)}: ${JSON.stringify(findings)}`,
        ).toEqual([]);
      }
    }
  });

  it('verifies AGENTS.md, 4 core Agent Skills, and 6 ADRs are present', () => {
    const requiredFiles = [
      'AGENTS.md',
      'CLAUDE.md',
      '.cursor/rules/traceforge.mdc',
      '.agents/skills/forge-new-app/SKILL.md',
      '.agents/skills/debug-auth-drift/SKILL.md',
      '.agents/skills/evolve-framework/SKILL.md',
      '.agents/skills/verify-and-deploy/SKILL.md',
      'docs/ARCHITECTURE.md',
      'docs/adr/001-monorepo-dag-and-agent-first-contracts.md',
      'docs/adr/002-redact-first-security-boundary.md',
      'docs/adr/003-dual-layer-connector-abstraction.md',
      'docs/adr/004-multi-scope-auth-and-vault.md',
      'docs/adr/005-tiered-anti-corruption-verification.md',
      'docs/adr/006-unified-gateway-and-approval-policy.md',
    ];
    for (const rel of requiredFiles) {
      const full = path.join(REPO_ROOT, rel);
      expect(fs.existsSync(full), `Missing Agent engineering file: ${rel}`).toBe(true);
      expect(fs.readFileSync(full, 'utf8').trim().length).toBeGreaterThan(30);
    }
  });
});
