import { integer, sqliteTable, text, primaryKey } from 'drizzle-orm/sqlite-core';

export const pipelinesTable = sqliteTable('pipelines', {
  appId: text('app_id').primaryKey(),
  stage: text('stage').notNull(),
  stateJson: text('state_json').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const auditLogsTable = sqliteTable('audit_logs', {
  id: text('id').primaryKey(),
  timestamp: text('timestamp').notNull(),
  connectorId: text('connector_id').notNull(),
  toolName: text('tool_name').notNull(),
  riskLevel: text('risk_level').notNull(),
  surface: text('surface').notNull(),
  callerId: text('caller_id').notNull(),
  identityScope: text('identity_scope').notNull(),
  subjectId: text('subject_id').notNull(),
  policyAction: text('policy_action').notNull(),
  dryRun: integer('dry_run', { mode: 'boolean' }).notNull(),
  approvalTicketId: text('approval_ticket_id'),
  status: text('status').notNull(),
  errorCode: text('error_code'),
  durationMs: integer('duration_ms').notNull(),
  redactedArgsJson: text('redacted_args_json').notNull(),
  responseBytes: integer('response_bytes').notNull(),
});

export const approvalTicketsTable = sqliteTable('approval_tickets', {
  ticketId: text('ticket_id').primaryKey(),
  connectorId: text('connector_id').notNull(),
  toolName: text('tool_name').notNull(),
  riskLevel: text('risk_level').notNull(),
  callerId: text('caller_id').notNull(),
  identityScope: text('identity_scope').notNull(),
  subjectId: text('subject_id').notNull(),
  redactedArgsJson: text('redacted_args_json').notNull(),
  rawArgsEncrypted: text('raw_args_encrypted'),
  status: text('status').notNull(),
  reason: text('reason'),
  decidedBy: text('decided_by'),
  decisionNote: text('decision_note'),
  executionResultJson: text('execution_result_json'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
  expiresAt: text('expires_at').notNull(),
});

export const policyRulesTable = sqliteTable('policy_rules', {
  id: text('id').primaryKey(),
  rulesJson: text('rules_json').notNull(),
  updatedAt: text('updated_at').notNull(),
});

export const vaultCredentialsTable = sqliteTable(
  'vault_credentials',
  {
    connectorId: text('connector_id').notNull(),
    scope: text('scope').notNull(),
    subjectId: text('subject_id').notNull(),
    strategy: text('strategy').notNull(),
    secretKeysJson: text('secret_keys_json').notNull(),
    metadataJson: text('metadata_json'),
    encryptedPayload: text('encrypted_payload').notNull(),
    health: text('health').notNull(),
    healthMessage: text('health_message'),
    expiresAt: text('expires_at'),
    createdAt: text('created_at').notNull(),
    updatedAt: text('updated_at').notNull(),
  },
  (table) => [primaryKey({ columns: [table.connectorId, table.scope, table.subjectId] })],
);
