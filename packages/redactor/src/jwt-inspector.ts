export interface JwtStructureMeta {
  jwtAlg?: string;
  jwtClaimKeys?: string[];
  jwtTtlSeconds?: number;
}

const JWT_REGEX = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;

export function isJwtString(value: string): boolean {
  return JWT_REGEX.test(value.trim());
}

/**
 * Extracts ONLY structural metadata (algorithm, claim key names, TTL duration) from a JWT.
 * Never returns claim values, user identifiers, or the raw token.
 */
export function inspectJwtStructure(token: string): JwtStructureMeta | undefined {
  const parts = token.trim().split('.');
  if (parts.length !== 3) return undefined;
  try {
    const header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >;
    const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as Record<
      string,
      unknown
    >;
    const iat = typeof payload.iat === 'number' ? payload.iat : undefined;
    const exp = typeof payload.exp === 'number' ? payload.exp : undefined;
    return {
      jwtAlg: typeof header.alg === 'string' ? header.alg : undefined,
      jwtClaimKeys: Object.keys(payload).sort(),
      jwtTtlSeconds: iat !== undefined && exp !== undefined && exp > iat ? exp - iat : undefined,
    };
  } catch {
    return undefined;
  }
}
