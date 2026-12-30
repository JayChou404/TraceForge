import crypto from 'node:crypto';
import {
  type AuthExecutionContext,
  CompositeAuthRuntime,
  IntranetHttpTransport,
  normalizeIdentityScope,
} from '@traceforge/auth-runtime';
import { executeTool } from '@traceforge/connector-sdk';
import {
  type ApprovalTicket,
  type AuditLogEntry,
  ErrorCodes,
  TraceForgeError,
  toTraceForgeError,
} from '@traceforge/core';
import type { ToolInvocationOutcome, ToolInvocationRequest } from '@traceforge/exporters';
import { redactObjectForAudit } from '@traceforge/redactor';
import type { SecretVaultAdapter, StateStoreAdapter } from '@traceforge/storage';
import { PolicyEngine } from './policy-engine.js';
import type { ConnectorRegistry } from './registry.js';

export interface GatewayExecutorOptions {
  registry: ConnectorRegistry;
  store: StateStoreAdapter;
  vault: SecretVaultAdapter;
  policyEngine?: PolicyEngine;
  publicBaseUrl?: string;
  approvalWebhookUrl?: string;
  approvalTtlMs?: number;
}

/**
 * Single unified execution kernel shared across MCP Streamable HTTP, MCP stdio,
 * OpenAPI/REST, CLI, Web Playground, and Approval Ticket execution.
 */
export class GatewayExecutor {
  public readonly policyEngine: PolicyEngine;
  private readonly authRuntime = new CompositeAuthRuntime();
  private readonly publicBaseUrl: string;
  private readonly approvalWebhookUrl?: string;
  private readonly approvalTtlMs: number;

  constructor(private readonly opts: GatewayExecutorOptions) {
    this.policyEngine = opts.policyEngine ?? new PolicyEngine();
    this.publicBaseUrl = opts.publicBaseUrl ?? 'http://127.0.0.1:4780';
    this.approvalWebhookUrl = opts.approvalWebhookUrl ?? process.env.TRACEFORGE_APPROVAL_WEBHOOK_URL;
    this.approvalTtlMs = opts.approvalTtlMs ?? 30 * 60 * 1000;
  }

  async invoke(
    req: ToolInvocationRequest,
    internalOpts?: { bypassApproval?: boolean; overrideBaseUrl?: string },
  ): Promise<ToolInvocationOutcome> {
    const started = Date.now();
    const connector = this.opts.registry.get(req.connectorId);
    if (!connector) {
      return this.errorOutcome(
        new TraceForgeError({
          code: ErrorCodes.NOT_FOUND,
          message: `Connector "${req.connectorId}" is not registered in TraceForge Gateway.`,
          recoverable: true,
          recoveryHints: ['Check registered connectors via GET /admin/api/connectors or reload.'],
        }),
        started,
      );
    }

    const tool = connector.getTool(req.toolName);
    if (!tool) {
      return this.errorOutcome(
        new TraceForgeError({
          code: ErrorCodes.NOT_FOUND,
          message: `Tool "${req.toolName}" not found on connector "${req.connectorId}".`,
          recoverable: true,
          recoveryHints: [
            `Available tools: ${connector.tools.map((t) => t.name).join(', ')}`,
          ],
        }),
        started,
      );
    }

    const callerId = req.callerId ?? 'anonymous-agent';
    const identityScope = normalizeIdentityScope(
      req.identityScope,
      connector.manifest.auth.defaultIdentityMode,
    );
    const subjectId = req.subjectId ?? (identityScope === 'per-user' ? '' : 'default');
    const redactedArgs = redactObjectForAudit(req.input ?? {});

    // Evaluate policy engine
    const evaluation = this.policyEngine.evaluate({
      connectorId: connector.manifest.id,
      toolName: tool.name,
      riskLevel: tool.riskLevel,
      callerId,
    });

    if (evaluation.rateLimited) {
      const err = new TraceForgeError({
        code: ErrorCodes.RATE_LIMITED,
        message: `Rate limit exceeded for ${connector.manifest.id}.${tool.name} (caller: ${callerId}).`,
        recoverable: true,
        recoveryHints: ['Wait briefly before retrying this tool call.'],
      });
      await this.recordAudit({
        connectorId: connector.manifest.id,
        toolName: tool.name,
        riskLevel: tool.riskLevel,
        surface: req.surface,
        callerId,
        identityScope,
        subjectId: subjectId || 'unspecified',
        policyAction: evaluation.action,
        dryRun: Boolean(req.dryRun),
        status: 'denied',
        errorCode: err.code,
        durationMs: Date.now() - started,
        redactedArgs,
        responseBytes: 0,
      });
      return this.errorOutcome(err, started, 'denied');
    }

    if (evaluation.action === 'deny') {
      const err = new TraceForgeError({
        code: ErrorCodes.POLICY_DENIED,
        message: `Execution of ${connector.manifest.id}.${tool.name} denied by gateway policy.`,
        recoverable: false,
        recoveryHints: ['Contact gateway administrator to adjust tool policy rules.'],
      });
      await this.recordAudit({
        connectorId: connector.manifest.id,
        toolName: tool.name,
        riskLevel: tool.riskLevel,
        surface: req.surface,
        callerId,
        identityScope,
        subjectId: subjectId || 'unspecified',
        policyAction: 'deny',
        dryRun: Boolean(req.dryRun),
        status: 'denied',
        errorCode: err.code,
        durationMs: Date.now() - started,
        redactedArgs,
        responseBytes: 0,
      });
      return this.errorOutcome(err, started, 'denied');
    }

    const effectiveDryRun = Boolean(req.dryRun) || evaluation.action === 'dry_run';

    // Handle require_approval unless dryRun or already approved ticket / internal bypass
    let approvalBypassed = Boolean(internalOpts?.bypassApproval);
    if (!approvalBypassed && !effectiveDryRun && evaluation.action === 'require_approval') {
      if (req.approvalTicketId) {
        const ticket = await this.opts.store.getApprovalTicket(req.approvalTicketId);
        if (ticket && ticket.status === 'approved' && ticket.connectorId === connector.manifest.id && ticket.toolName === tool.name) {
          approvalBypassed = true;
        } else {
          return this.errorOutcome(
            new TraceForgeError({
              code: ErrorCodes.APPROVAL_INVALID,
              message: `Approval ticket "${req.approvalTicketId}" is missing, not approved, or mismatched.`,
              recoverable: true,
            }),
            started,
            'denied',
          );
        }
      } else {
        // Create persistent ApprovalTicket and return structured APPROVAL_REQUIRED
        const now = new Date();
        const ticketId = `appr_${crypto.randomBytes(6).toString('hex')}`;
        const ticket: ApprovalTicket = {
          ticketId,
          connectorId: connector.manifest.id,
          toolName: tool.name,
          riskLevel: tool.riskLevel,
          callerId,
          identityScope,
          subjectId: subjectId || 'default',
          redactedArgs,
          rawArgsEncrypted: this.opts.vault.encryptOpaque(JSON.stringify(req.input ?? {})),
          status: 'pending',
          reason: evaluation.matchedRule.reason,
          createdAt: now.toISOString(),
          updatedAt: now.toISOString(),
          expiresAt: new Date(now.getTime() + this.approvalTtlMs).toISOString(),
        };
        await this.opts.store.createApprovalTicket(ticket);
        await this.dispatchApprovalWebhook(ticket);

        await this.recordAudit({
          connectorId: connector.manifest.id,
          toolName: tool.name,
          riskLevel: tool.riskLevel,
          surface: req.surface,
          callerId,
          identityScope,
          subjectId: subjectId || 'default',
          policyAction: 'require_approval',
          dryRun: false,
          approvalTicketId: ticketId,
          status: 'pending_approval',
          errorCode: ErrorCodes.APPROVAL_REQUIRED,
          durationMs: Date.now() - started,
          redactedArgs,
          responseBytes: 0,
        });

        const reviewUrl = `${this.publicBaseUrl.replace(/\/$/, '')}/#approvals/${ticketId}`;
        return {
          ok: false,
          status: 'pending_approval',
          approvalTicketId: ticketId,
          approvalReviewUrl: reviewUrl,
          error: {
            code: ErrorCodes.APPROVAL_REQUIRED,
            message: `Tool "${connector.manifest.id}.${tool.name}" (${tool.riskLevel}) requires human approval before execution.`,
            recoverable: true,
            recoveryHints: [
              `Ask an operator to approve ticket "${ticketId}" at ${reviewUrl} or via CLI: traceforge approvals approve ${ticketId}`,
              `To preview safely without approval, re-invoke with dryRun=true.`,
            ],
          },
          durationMs: Date.now() - started,
        };
      }
    }

    const transport = new IntranetHttpTransport(connector.manifest.transport);
    const authCtx: AuthExecutionContext = {
      connectorId: connector.manifest.id,
      baseUrl: connector.manifest.baseUrl,
      overrideBaseUrl: internalOpts?.overrideBaseUrl,
      authConfig: connector.manifest.auth,
      identityScope,
      subjectId,
      vault: this.opts.vault,
      transport,
      customSigner: connector.customSigner,
    };

    try {
      const result = await executeTool(tool, req.input ?? {}, authCtx, {
        authRuntime: this.authRuntime,
        defaultHeaders: connector.manifest.defaultHeaders,
        dryRun: effectiveDryRun,
        maxResponseBytesOverride: evaluation.maxResponseBytes,
        desktopDriverCapability: connector.manifest.desktopDriver,
      });

      const durationMs = Date.now() - started;
      await this.recordAudit({
        connectorId: connector.manifest.id,
        toolName: tool.name,
        riskLevel: tool.riskLevel,
        surface: req.surface,
        callerId,
        identityScope,
        subjectId: subjectId || 'default',
        policyAction: evaluation.action,
        dryRun: result.dryRun,
        approvalTicketId: req.approvalTicketId,
        status: result.dryRun ? 'dry_run' : 'success',
        durationMs,
        redactedArgs,
        responseBytes: result.byteLength,
      });

      return {
        ok: true,
        status: result.dryRun ? 'dry_run' : 'success',
        data: result.data,
        truncated: result.truncated,
        durationMs,
      };
    } catch (err) {
      const tfErr = toTraceForgeError(err);
      const durationMs = Date.now() - started;
      await this.recordAudit({
        connectorId: connector.manifest.id,
        toolName: tool.name,
        riskLevel: tool.riskLevel,
        surface: req.surface,
        callerId,
        identityScope,
        subjectId: subjectId || 'default',
        policyAction: evaluation.action,
        dryRun: effectiveDryRun,
        approvalTicketId: req.approvalTicketId,
        status: 'error',
        errorCode: tfErr.code,
        durationMs,
        redactedArgs,
        responseBytes: 0,
      });
      return this.errorOutcome(tfErr, started);
    } finally {
      await transport.close();
    }
  }

  /**
   * Approves a pending ticket AND immediately executes the frozen request,
   * persisting the decision, approver identity, and execution outcome.
   */
  async approveAndExecuteTicket(
    ticketId: string,
    decidedBy: string,
    decisionNote?: string,
  ): Promise<{ ticket: ApprovalTicket; outcome: ToolInvocationOutcome }> {
    const ticket = await this.opts.store.getApprovalTicket(ticketId);
    if (!ticket) {
      throw new TraceForgeError({
        code: ErrorCodes.NOT_FOUND,
        message: `Approval ticket "${ticketId}" not found.`,
        recoverable: false,
      });
    }
    if (ticket.status !== 'pending') {
      throw new TraceForgeError({
        code: ErrorCodes.CONFLICT,
        message: `Approval ticket "${ticketId}" is already in status "${ticket.status}".`,
        recoverable: false,
      });
    }

    const args = ticket.rawArgsEncrypted
      ? (JSON.parse(this.opts.vault.decryptOpaque(ticket.rawArgsEncrypted)) as Record<string, unknown>)
      : ticket.redactedArgs;

    await this.opts.store.updateApprovalTicket(ticketId, {
      status: 'approved',
      decidedBy,
      decisionNote,
    });

    const outcome = await this.invoke(
      {
        connectorId: ticket.connectorId,
        toolName: ticket.toolName,
        input: args,
        surface: 'approval',
        callerId: ticket.callerId,
        identityScope: ticket.identityScope,
        subjectId: ticket.subjectId,
        approvalTicketId: ticketId,
      },
      { bypassApproval: true },
    );

    const updated = await this.opts.store.updateApprovalTicket(ticketId, {
      status: outcome.ok ? 'executed' : 'failed',
      decidedBy,
      decisionNote,
      executionResult: outcome,
    });

    return {
      ticket: updated!,
      outcome,
    };
  }

  async rejectTicket(
    ticketId: string,
    decidedBy: string,
    decisionNote?: string,
  ): Promise<ApprovalTicket> {
    const ticket = await this.opts.store.getApprovalTicket(ticketId);
    if (!ticket) {
      throw new TraceForgeError({
        code: ErrorCodes.NOT_FOUND,
        message: `Approval ticket "${ticketId}" not found.`,
        recoverable: false,
      });
    }
    if (ticket.status !== 'pending') {
      throw new TraceForgeError({
        code: ErrorCodes.CONFLICT,
        message: `Approval ticket "${ticketId}" is already "${ticket.status}".`,
        recoverable: false,
      });
    }
    const updated = await this.opts.store.updateApprovalTicket(ticketId, {
      status: 'rejected',
      decidedBy,
      decisionNote: decisionNote ?? 'Rejected by operator',
    });
    return updated!;
  }

  async checkConnectorAuthHealth(
    connectorId: string,
    scope?: AuthExecutionContext['identityScope'],
    subjectId?: string,
  ) {
    const connector = this.opts.registry.get(connectorId);
    if (!connector) {
      throw new TraceForgeError({
        code: ErrorCodes.NOT_FOUND,
        message: `Connector "${connectorId}" not found.`,
        recoverable: false,
      });
    }
    const transport = new IntranetHttpTransport(connector.manifest.transport);
    try {
      return await this.authRuntime.checkHealth({
        connectorId: connector.manifest.id,
        baseUrl: connector.manifest.baseUrl,
        authConfig: connector.manifest.auth,
        identityScope: scope ?? connector.manifest.auth.defaultIdentityMode,
        subjectId: subjectId ?? 'default',
        vault: this.opts.vault,
        transport,
        customSigner: connector.customSigner,
      });
    } finally {
      await transport.close();
    }
  }

  private async dispatchApprovalWebhook(ticket: ApprovalTicket): Promise<void> {
    if (!this.approvalWebhookUrl) return;
    try {
      await fetch(this.approvalWebhookUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          event: 'traceforge.approval.required',
          ticketId: ticket.ticketId,
          connectorId: ticket.connectorId,
          toolName: ticket.toolName,
          riskLevel: ticket.riskLevel,
          callerId: ticket.callerId,
          redactedArgs: ticket.redactedArgs,
          reviewUrl: `${this.publicBaseUrl.replace(/\/$/, '')}/#approvals/${ticket.ticketId}`,
        }),
      });
    } catch {
      // Non-fatal webhook failure
    }
  }

  private async recordAudit(entry: Omit<AuditLogEntry, 'id' | 'timestamp'>): Promise<void> {
    await this.opts.store.appendAuditLog({
      id: `aud_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      ...entry,
    });
  }

  private errorOutcome(
    err: TraceForgeError,
    startedMs: number,
    status: ToolInvocationOutcome['status'] = 'error',
  ): ToolInvocationOutcome {
    return {
      ok: false,
      status,
      error: {
        code: err.code,
        message: err.message,
        recoverable: err.recoverable,
        recoveryHints: err.recoveryHints,
      },
      durationMs: Date.now() - startedMs,
    };
  }
}
