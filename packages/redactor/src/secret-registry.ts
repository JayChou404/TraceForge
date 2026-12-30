import type { RedactedSecretRef, SecretKind } from '@traceforge/core';
import { inspectJwtStructure, isJwtString } from './jwt-inspector.js';

interface InternalEntry {
  ref: RedactedSecretRef;
}

/**
 * Deterministic secret registry within a single capture redaction pass.
 * Identical secret values reuse the exact same typed placeholder so cross-request
 * auth linkages (e.g., Set-Cookie CSRF -> X-CSRF-Token) remain completely analyzable
 * without exposing the real secret.
 */
export class SecretPlaceholderRegistry {
  private readonly valueToPlaceholder = new Map<string, string>();
  private readonly entries = new Map<string, InternalEntry>();
  private readonly counters = new Map<SecretKind, number>();
  public totalReplacements = 0;

  register(
    rawValue: string,
    kind: SecretKind,
    location: string,
    options?: { nameHint?: string; cookieFlags?: string[] },
  ): string {
    const trimmed = rawValue.trim();
    if (!trimmed) return rawValue;

    this.totalReplacements += 1;
    const existingPlaceholder = this.valueToPlaceholder.get(trimmed);
    if (existingPlaceholder) {
      const entry = this.entries.get(existingPlaceholder)!;
      if (!entry.ref.locations.includes(location)) {
        entry.ref.locations.push(location);
      }
      if (!entry.ref.nameHint && options?.nameHint) {
        entry.ref.nameHint = options.nameHint;
      }
      return existingPlaceholder;
    }

    const effectiveKind: SecretKind =
      kind === 'bearer_token' && isJwtString(trimmed) ? 'bearer_jwt' : kind;

    const nextCount = (this.counters.get(effectiveKind) ?? 0) + 1;
    this.counters.set(effectiveKind, nextCount);
    const placeholder = `{{SECRET:${effectiveKind}_${nextCount}}}`;

    const jwtMeta =
      effectiveKind === 'bearer_jwt' || isJwtString(trimmed)
        ? inspectJwtStructure(trimmed)
        : undefined;

    const metadata =
      jwtMeta || options?.cookieFlags
        ? {
            ...jwtMeta,
            ...(options?.cookieFlags ? { cookieFlags: options.cookieFlags } : {}),
          }
        : undefined;

    const ref: RedactedSecretRef = {
      placeholder,
      kind: effectiveKind,
      ...(options?.nameHint ? { nameHint: options.nameHint } : {}),
      locations: [location],
      ...(metadata ? { metadata } : {}),
    };

    this.valueToPlaceholder.set(trimmed, placeholder);
    this.entries.set(placeholder, { ref });
    return placeholder;
  }

  getAllRefs(): RedactedSecretRef[] {
    return [...this.entries.values()].map((e) => e.ref);
  }

  getCountsByKind(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [k, v] of this.counters.entries()) {
      out[k] = v;
    }
    return out;
  }

  getRawValues(): string[] {
    return [...this.valueToPlaceholder.keys()];
  }

  /**
   * Returns `[rawValue, placeholder]` sorted longest-first for Pass-2 global cross-exchange sweeping.
   */
  getRawValuePlaceholderPairs(): Array<[string, string]> {
    return [...this.valueToPlaceholder.entries()]
      .filter(([raw]) => raw.length >= 6)
      .sort((a, b) => b[0].length - a[0].length);
  }
}
