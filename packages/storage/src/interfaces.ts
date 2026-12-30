import type {
  ApprovalStatus,
  ApprovalTicket,
  AuditLogEntry,
  AuthStrategyType,
  IdentityScope,
  PipelineState,
  ToolPolicyRule,
} from '@traceforge/core';

export type CredentialHealth = 'healthy' | 'expiring' | 'expired' | 'mfa_required' | 'unknown';

export interface CredentialKey {
  connectorId: string;
  scope: IdentityScope;
  /**
   * For `operator` or `service-account`, usually `"default"`.
   * For `per-user`, MUST be the authenticated end-user subject identifier.
   */
  subjectId: string;
}

export interface CredentialSecretPayload {
  strategy: AuthStrategyType;
  /** Arbitrary secret key-value fields (e.g., accessToken, refreshToken, apiKey, password, hmacSecret, cookies, csrfToken, storageStateJson) */
  secrets: Record<string, string>;
  /** Non-secret metadata such as loginUrl, username hint, cookie domain */
  metadata?: Record<string, unknown>;
  expiresAt?: string;
}

export interface CredentialRecord extends CredentialKey {
  payload: CredentialSecretPayload;
  health: CredentialHealth;
  healthMessage?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CredentialMetadata extends CredentialKey {
  strategy: AuthStrategyType;
  secretKeys: string[];
  metadata?: Record<string, unknown>;
  health: CredentialHealth;
  healthMessage?: string;
  expiresAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface SecretVaultAdapter {
  putCredential(key: CredentialKey, payload: CredentialSecretPayload): Promise<CredentialMetadata>;
  getCredential(key: CredentialKey): Promise<CredentialRecord | null>;
  deleteCredential(key: CredentialKey): Promise<boolean>;
  listMetadata(connectorId?: string): Promise<CredentialMetadata[]>;
  updateHealth(
    key: CredentialKey,
    health: CredentialHealth,
    message?: string,
    expiresAt?: string,
  ): Promise<void>;
  /**
   * Returns raw high-entropy secret strings stored for a connector solely for
   * outbound secret-leak detection guards. Never expose to API callers or LLMs.
   */
  getKnownSecretValues(connectorId: string): Promise<string[]>;
  /** Encrypt arbitrary JSON payload (e.g. frozen approval ticket args) using vault key */
  encryptOpaque(plaintext: string): string;
  decryptOpaque(ciphertext: string): string;
}

export interface AuditLogFilter {
  connectorId?: string;
  toolName?: string;
  riskLevel?: 'read' | 'write' | 'destructive';
  status?: AuditLogEntry['status'];
  limit?: number;
}

export interface ApprovalFilter {
  connectorId?: string;
  status?: ApprovalStatus;
  limit?: number;
}

export interface StateStoreAdapter {
  upsertPipeline(state: PipelineState): Promise<void>;
  getPipeline(appId: string): Promise<PipelineState | null>;
  listPipelines(): Promise<PipelineState[]>;

  appendAuditLog(entry: AuditLogEntry): Promise<void>;
  listAuditLogs(filter?: AuditLogFilter): Promise<AuditLogEntry[]>;

  createApprovalTicket(ticket: ApprovalTicket): Promise<void>;
  getApprovalTicket(ticketId: string): Promise<ApprovalTicket | null>;
  listApprovalTickets(filter?: ApprovalFilter): Promise<ApprovalTicket[]>;
  updateApprovalTicket(
    ticketId: string,
    patch: Partial<Pick<ApprovalTicket, 'status' | 'decidedBy' | 'decisionNote' | 'executionResult' | 'updatedAt'>>,
  ): Promise<ApprovalTicket | null>;

  getPolicyRules(): Promise<ToolPolicyRule[]>;
  savePolicyRules(rules: ToolPolicyRule[]): Promise<void>;

  close(): void;
}
