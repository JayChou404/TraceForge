import type { PolicyAction, RiskLevel, ToolPolicyRule } from '@traceforge/core';

export const DEFAULT_POLICY_RULES: ToolPolicyRule[] = [
  {
    connectorId: '*',
    toolName: '*',
    riskLevel: 'read',
    action: 'allow',
    rateLimit: { maxRequests: 120, windowMs: 60_000 },
    maxResponseBytes: 32_768,
    reason: 'Default policy: read-only tools are auto-allowed with rate limit and context budget.',
  },
  {
    connectorId: '*',
    toolName: '*',
    riskLevel: 'write',
    action: 'allow',
    rateLimit: { maxRequests: 30, windowMs: 60_000 },
    reason: 'Default policy: write tools are allowed with strict rate limiting and full audit trail.',
  },
  {
    connectorId: '*',
    toolName: '*',
    riskLevel: 'destructive',
    action: 'require_approval',
    rateLimit: { maxRequests: 10, windowMs: 60_000 },
    reason: 'Default corporate guardrail: destructive tools require human approval in Web Console.',
  },
];

export interface PolicyEvaluationResult {
  action: PolicyAction;
  matchedRule: ToolPolicyRule;
  rateLimited: boolean;
  maxResponseBytes?: number;
}

function ruleSpecificity(rule: ToolPolicyRule): number {
  let score = 0;
  if (rule.connectorId !== '*') score += 4;
  if (rule.toolName !== '*') score += 2;
  if (rule.riskLevel !== undefined) score += 1;
  return score;
}

/**
 * Policy & sliding-window rate-limit engine evaluated before every Agent tool invocation.
 */
export class PolicyEngine {
  private rules: ToolPolicyRule[];
  private readonly windows = new Map<string, number[]>();

  constructor(customRules?: ToolPolicyRule[]) {
    this.rules = customRules && customRules.length > 0 ? [...customRules] : [...DEFAULT_POLICY_RULES];
  }

  getRules(): ToolPolicyRule[] {
    return [...this.rules];
  }

  setRules(rules: ToolPolicyRule[]): void {
    this.rules = rules.length > 0 ? [...rules] : [...DEFAULT_POLICY_RULES];
  }

  evaluate(params: {
    connectorId: string;
    toolName: string;
    riskLevel: RiskLevel;
    callerId: string;
  }): PolicyEvaluationResult {
    const candidates = this.rules.filter((r) => {
      const matchConn = r.connectorId === '*' || r.connectorId === params.connectorId;
      const matchTool = r.toolName === '*' || r.toolName === params.toolName;
      const matchRisk = r.riskLevel === undefined || r.riskLevel === params.riskLevel;
      return matchConn && matchTool && matchRisk;
    });

    candidates.sort((a, b) => ruleSpecificity(b) - ruleSpecificity(a));
    const matched = candidates[0] ?? {
      connectorId: '*',
      toolName: '*',
      action: params.riskLevel === 'destructive' ? ('require_approval' as const) : ('allow' as const),
    };

    let rateLimited = false;
    if (matched.rateLimit) {
      const key = `${params.connectorId}:${params.toolName}:${params.callerId}`;
      const now = Date.now();
      const windowStart = now - matched.rateLimit.windowMs;
      const timestamps = (this.windows.get(key) ?? []).filter((ts) => ts > windowStart);
      if (timestamps.length >= matched.rateLimit.maxRequests) {
        rateLimited = true;
      } else {
        timestamps.push(now);
        this.windows.set(key, timestamps);
      }
    }

    return {
      action: matched.action,
      matchedRule: matched,
      rateLimited,
      maxResponseBytes: matched.maxResponseBytes,
    };
  }
}
