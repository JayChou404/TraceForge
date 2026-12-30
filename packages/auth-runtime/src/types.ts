import type {
  AuthStrategyType,
  ConnectorAuthConfig,
  HttpMethod,
  IdentityScope,
  TransportConfig,
} from '@traceforge/core';
import type { CredentialHealth, CredentialRecord, SecretVaultAdapter } from '@traceforge/storage';

export interface OutboundRequest {
  method: HttpMethod;
  url: string;
  path: string;
  headers: Record<string, string>;
  bodyText?: string;
}

export interface UpstreamResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  bodyText: string;
  bodyJson?: unknown;
}

export interface HttpTransport {
  send(req: OutboundRequest): Promise<UpstreamResponse>;
  close?(): Promise<void>;
}

export interface AuthExecutionContext {
  connectorId: string;
  baseUrl: string;
  authConfig: ConnectorAuthConfig;
  identityScope: IdentityScope;
  subjectId: string;
  vault: SecretVaultAdapter;
  transport: HttpTransport;
  customSigner?: CustomSignerHook;
  /** Optional runtime override for base URL (e.g. L1 Replay Mock Server) */
  overrideBaseUrl?: string;
}

/**
 * Extension hook for frontend JS-computed request signing (HMAC, nonce, timestamp, custom digests).
 */
export interface CustomSignerHook {
  readonly name: string;
  sign(
    request: OutboundRequest,
    secrets: Record<string, string>,
    ctx: AuthExecutionContext,
  ): Promise<Record<string, string>> | Record<string, string>;
}

export interface AuthHealthCheckResult {
  connectorId: string;
  scope: IdentityScope;
  subjectId: string;
  status: CredentialHealth;
  message: string;
  checkedAt: string;
  expiresAt?: string;
  mfaReauthHint?: string;
}

export interface AuthStrategy {
  readonly type: AuthStrategyType;
  applyAuth(
    request: OutboundRequest,
    credential: CredentialRecord | null,
    ctx: AuthExecutionContext,
  ): Promise<OutboundRequest>;
  refresh?(
    credential: CredentialRecord,
    ctx: AuthExecutionContext,
  ): Promise<CredentialRecord | null>;
  healthCheck?(
    credential: CredentialRecord | null,
    ctx: AuthExecutionContext,
  ): Promise<AuthHealthCheckResult>;
}

export interface ResolvedTransportOptions extends Partial<TransportConfig> {}
