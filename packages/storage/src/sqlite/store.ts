import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { and, desc, eq } from 'drizzle-orm';
import { drizzle, type BetterSQLite3Database } from 'drizzle-orm/better-sqlite3';
import {
  type ApprovalTicket,
  ApprovalTicketSchema,
  type AuditLogEntry,
  AuditLogEntrySchema,
  type PipelineState,
  PipelineStateSchema,
  type ToolPolicyRule,
  ToolPolicyRuleSchema,
} from '@traceforge/core';
import type { ApprovalFilter, AuditLogFilter, StateStoreAdapter } from '../interfaces.js';
import * as schema from './schema.js';

const INIT_SQL = `
CREATE TABLE IF NOT EXISTS pipelines (
  app_id TEXT PRIMARY KEY,
  stage TEXT NOT NULL,
  state_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  connector_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  surface TEXT NOT NULL,
  caller_id TEXT NOT NULL,
  identity_scope TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  policy_action TEXT NOT NULL,
  dry_run INTEGER NOT NULL,
  approval_ticket_id TEXT,
  status TEXT NOT NULL,
  error_code TEXT,
  duration_ms INTEGER NOT NULL,
  redacted_args_json TEXT NOT NULL,
  response_bytes INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_connector_ts ON audit_logs (connector_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS approval_tickets (
  ticket_id TEXT PRIMARY KEY,
  connector_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  risk_level TEXT NOT NULL,
  caller_id TEXT NOT NULL,
  identity_scope TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  redacted_args_json TEXT NOT NULL,
  raw_args_encrypted TEXT,
  status TEXT NOT NULL,
  reason TEXT,
  decided_by TEXT,
  decision_note TEXT,
  execution_result_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_approval_tickets_status ON approval_tickets (status, created_at DESC);

CREATE TABLE IF NOT EXISTS policy_rules (
  id TEXT PRIMARY KEY,
  rules_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_credentials (
  connector_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  strategy TEXT NOT NULL,
  secret_keys_json TEXT NOT NULL,
  metadata_json TEXT,
  encrypted_payload TEXT NOT NULL,
  health TEXT NOT NULL,
  health_message TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (connector_id, scope, subject_id)
);
`;

export function openSqliteDatabase(dbPath: string): {
  sqlite: Database.Database;
  db: BetterSQLite3Database<typeof schema>;
} {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const sqlite = new Database(dbPath);
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');
  sqlite.exec(INIT_SQL);
  const db = drizzle(sqlite, { schema });
  return { sqlite, db };
}

export class SqliteStateStore implements StateStoreAdapter {
  public readonly sqlite: Database.Database;
  public readonly db: BetterSQLite3Database<typeof schema>;

  constructor(dbPath: string) {
    const opened = openSqliteDatabase(dbPath);
    this.sqlite = opened.sqlite;
    this.db = opened.db;
  }

  async upsertPipeline(state: PipelineState): Promise<void> {
    const parsed = PipelineStateSchema.parse(state);
    await this.db
      .insert(schema.pipelinesTable)
      .values({
        appId: parsed.appId,
        stage: parsed.stage,
        stateJson: JSON.stringify(parsed),
        updatedAt: parsed.updatedAt,
      })
      .onConflictDoUpdate({
        target: schema.pipelinesTable.appId,
        set: {
          stage: parsed.stage,
          stateJson: JSON.stringify(parsed),
          updatedAt: parsed.updatedAt,
        },
      });
  }

  async getPipeline(appId: string): Promise<PipelineState | null> {
    const rows = await this.db
      .select()
      .from(schema.pipelinesTable)
      .where(eq(schema.pipelinesTable.appId, appId))
      .limit(1);
    const row = rows[0];
    if (!row) return null;
    return PipelineStateSchema.parse(JSON.parse(row.stateJson));
  }

  async listPipelines(): Promise<PipelineState[]> {
    const rows = await this.db
      .select()
      .from(schema.pipelinesTable)
      .orderBy(desc(schema.pipelinesTable.updatedAt));
    return rows.map((r) => PipelineStateSchema.parse(JSON.parse(r.stateJson)));
  }

  async appendAuditLog(entry: AuditLogEntry): Promise<void> {
    const parsed = AuditLogEntrySchema.parse(entry);
    await this.db.insert(schema.auditLogsTable).values({
      id: parsed.id,
      timestamp: parsed.timestamp,
      connectorId: parsed.connectorId,
      toolName: parsed.toolName,
      riskLevel: parsed.riskLevel,
      surface: parsed.surface,
      callerId: parsed.callerId,
      identityScope: parsed.identityScope,
      subjectId: parsed.subjectId,
      policyAction: parsed.policyAction,
      dryRun: parsed.dryRun,
      approvalTicketId: parsed.approvalTicketId ?? null,
      status: parsed.status,
      errorCode: parsed.errorCode ?? null,
      durationMs: Math.round(parsed.durationMs),
      redactedArgsJson: JSON.stringify(parsed.redactedArgs),
      responseBytes: parsed.responseBytes,
    });
  }

  async listAuditLogs(filter?: AuditLogFilter): Promise<AuditLogEntry[]> {
    const conditions = [];
    if (filter?.connectorId) {
      conditions.push(eq(schema.auditLogsTable.connectorId, filter.connectorId));
    }
    if (filter?.toolName) {
      conditions.push(eq(schema.auditLogsTable.toolName, filter.toolName));
    }
    if (filter?.riskLevel) {
      conditions.push(eq(schema.auditLogsTable.riskLevel, filter.riskLevel));
    }
    if (filter?.status) {
      conditions.push(eq(schema.auditLogsTable.status, filter.status));
    }

    const baseQuery = this.db.select().from(schema.auditLogsTable);
    const filteredQuery = conditions.length > 0 ? baseQuery.where(and(...conditions)) : baseQuery;
    const rows = await filteredQuery
      .orderBy(desc(schema.auditLogsTable.timestamp))
      .limit(filter?.limit ?? 100);

    return rows.map((r) =>
      AuditLogEntrySchema.parse({
        id: r.id,
        timestamp: r.timestamp,
        connectorId: r.connectorId,
        toolName: r.toolName,
        riskLevel: r.riskLevel,
        surface: r.surface,
        callerId: r.callerId,
        identityScope: r.identityScope,
        subjectId: r.subjectId,
        policyAction: r.policyAction,
        dryRun: r.dryRun,
        approvalTicketId: r.approvalTicketId ?? undefined,
        status: r.status,
        errorCode: r.errorCode ?? undefined,
        durationMs: r.durationMs,
        redactedArgs: JSON.parse(r.redactedArgsJson),
        responseBytes: r.responseBytes,
      }),
    );
  }

  async createApprovalTicket(ticket: ApprovalTicket): Promise<void> {
    const parsed = ApprovalTicketSchema.parse(ticket);
    await this.db.insert(schema.approvalTicketsTable).values({
      ticketId: parsed.ticketId,
      connectorId: parsed.connectorId,
      toolName: parsed.toolName,
      riskLevel: parsed.riskLevel,
      callerId: parsed.callerId,
      identityScope: parsed.identityScope,
      subjectId: parsed.subjectId,
      redactedArgsJson: JSON.stringify(parsed.redactedArgs),
      rawArgsEncrypted: parsed.rawArgsEncrypted ?? null,
      status: parsed.status,
      reason: parsed.reason ?? null,
      decidedBy: parsed.decidedBy ?? null,
      decisionNote: parsed.decisionNote ?? null,
      executionResultJson:
        parsed.executionResult !== undefined ? JSON.stringify(parsed.executionResult) : null,
      createdAt: parsed.createdAt,
      updatedAt: parsed.updatedAt,
      expiresAt: parsed.expiresAt,
    });
  }

  async getApprovalTicket(ticketId: string): Promise<ApprovalTicket | null> {
    const rows = await this.db
      .select()
      .from(schema.approvalTicketsTable)
      .where(eq(schema.approvalTicketsTable.ticketId, ticketId))
      .limit(1);
    const r = rows[0];
    if (!r) return null;
    return this.rowToApprovalTicket(r);
  }

  async listApprovalTickets(filter?: ApprovalFilter): Promise<ApprovalTicket[]> {
    const conditions = [];
    if (filter?.connectorId) {
      conditions.push(eq(schema.approvalTicketsTable.connectorId, filter.connectorId));
    }
    if (filter?.status) {
      conditions.push(eq(schema.approvalTicketsTable.status, filter.status));
    }

    const baseQuery = this.db.select().from(schema.approvalTicketsTable);
    const filteredQuery = conditions.length > 0 ? baseQuery.where(and(...conditions)) : baseQuery;
    const rows = await filteredQuery
      .orderBy(desc(schema.approvalTicketsTable.createdAt))
      .limit(filter?.limit ?? 100);
    return rows.map((r) => this.rowToApprovalTicket(r));
  }

  async updateApprovalTicket(
    ticketId: string,
    patch: Partial<
      Pick<
        ApprovalTicket,
        'status' | 'decidedBy' | 'decisionNote' | 'executionResult' | 'updatedAt'
      >
    >,
  ): Promise<ApprovalTicket | null> {
    const existing = await this.getApprovalTicket(ticketId);
    if (!existing) return null;

    const updatedAt = patch.updatedAt ?? new Date().toISOString();
    await this.db
      .update(schema.approvalTicketsTable)
      .set({
        ...(patch.status !== undefined ? { status: patch.status } : {}),
        ...(patch.decidedBy !== undefined ? { decidedBy: patch.decidedBy } : {}),
        ...(patch.decisionNote !== undefined ? { decisionNote: patch.decisionNote } : {}),
        ...(patch.executionResult !== undefined
          ? { executionResultJson: JSON.stringify(patch.executionResult) }
          : {}),
        updatedAt,
      })
      .where(eq(schema.approvalTicketsTable.ticketId, ticketId));

    return this.getApprovalTicket(ticketId);
  }

  async getPolicyRules(): Promise<ToolPolicyRule[]> {
    const rows = await this.db
      .select()
      .from(schema.policyRulesTable)
      .where(eq(schema.policyRulesTable.id, 'default'))
      .limit(1);
    const row = rows[0];
    if (!row) return [];
    const arr = JSON.parse(row.rulesJson) as unknown[];
    return arr.map((item) => ToolPolicyRuleSchema.parse(item));
  }

  async savePolicyRules(rules: ToolPolicyRule[]): Promise<void> {
    const validated = rules.map((r) => ToolPolicyRuleSchema.parse(r));
    const now = new Date().toISOString();
    await this.db
      .insert(schema.policyRulesTable)
      .values({
        id: 'default',
        rulesJson: JSON.stringify(validated),
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.policyRulesTable.id,
        set: {
          rulesJson: JSON.stringify(validated),
          updatedAt: now,
        },
      });
  }

  close(): void {
    this.sqlite.close();
  }

  private rowToApprovalTicket(r: typeof schema.approvalTicketsTable.$inferSelect): ApprovalTicket {
    return ApprovalTicketSchema.parse({
      ticketId: r.ticketId,
      connectorId: r.connectorId,
      toolName: r.toolName,
      riskLevel: r.riskLevel,
      callerId: r.callerId,
      identityScope: r.identityScope,
      subjectId: r.subjectId,
      redactedArgs: JSON.parse(r.redactedArgsJson),
      rawArgsEncrypted: r.rawArgsEncrypted ?? undefined,
      status: r.status,
      reason: r.reason ?? undefined,
      decidedBy: r.decidedBy ?? undefined,
      decisionNote: r.decisionNote ?? undefined,
      executionResult: r.executionResultJson ? JSON.parse(r.executionResultJson) : undefined,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
      expiresAt: r.expiresAt,
    });
  }
}
