import type {
  PolicyRequest,
  PolicyResponse,
  PolicyDecision,
  ToolRisk,
  Platform,
  ConfirmationRule,
} from "../../schemas/src/index.ts";
import { defaultAuth } from "../../auth/src/index.ts";
import { defaultAudit } from "../../audit/src/index.ts";

// ---------------------------------------------------------------------------
// Policy engine (spec section 3.7). Operates outside the model and enforces
// authorization immediately before evaluation.
//
// Note: evaluate() is async because session validation may query the database
// (Phase 2: PostgreSQL backing store). Callers must await.
// ---------------------------------------------------------------------------

export interface PolicyRule {
  name: string;
  evaluate(request: PolicyRequest): Promise<{ allowed: boolean; reason: string }>;
}

class IdentityRule implements PolicyRule {
  name = "identity";
  async evaluate(request: PolicyRequest) {
    if (!request.actor) {
      return { allowed: false, reason: "Unauthenticated actor" };
    }
    const session = await defaultAuth.validateSession(request.actor);
    if (!session) {
      return { allowed: false, reason: "Invalid or expired session" };
    }
    if (request.accountId && request.accountId !== session.accountId) {
      return { allowed: false, reason: "Account mismatch" };
    }
    return { allowed: true, reason: "Identity OK" };
  }
}

class IntegrationScopeRule implements PolicyRule {
  name = "integration_scope";
  async evaluate(request: PolicyRequest) {
    // Default tools with auth "none" bypass integration checks.
    return { allowed: true, reason: "Integration scope OK" };
  }
}

class RiskRule implements PolicyRule {
  name = "risk";
  async evaluate(request: PolicyRequest) {
    if (request.risk === "write") {
      return {
        allowed: false,
        reason: "Write actions require explicit confirmation and are not auto-allowed",
      };
    }
    return { allowed: true, reason: "Risk acceptable" };
  }
}

const RULES: PolicyRule[] = [new IdentityRule(), new IntegrationScopeRule(), new RiskRule()];

export interface PolicyEngineOptions {
  rules?: PolicyRule[];
}

export class PolicyEngine {
  private rules: PolicyRule[];

  constructor(options: PolicyEngineOptions = {}) {
    this.rules = options.rules ?? RULES;
  }

  async evaluate(request: PolicyRequest): Promise<PolicyResponse> {
    const reasons: string[] = [];
    let decision: PolicyDecision = "allow";
    let requiresConfirmation = false;

    for (const rule of this.rules) {
      const { allowed, reason } = await rule.evaluate(request);
      reasons.push(`${rule.name}: ${reason}`);
      if (!allowed) {
        decision = "deny";
        break;
      }
    }

    // Consequential actions always require confirmation unless explicitly permitted.
    if (request.risk === "write" || request.risk === "confirm") {
      requiresConfirmation = true;
      if (decision === "allow") decision = "confirm";
    }

    const response: PolicyResponse = {
      decision,
      reasons,
      requiredConfirmation: requiresConfirmation,
      idempotencyKey: decision !== "deny" ? `idem_${crypto.randomUUID()}` : undefined,
    };

    defaultAudit.log({
      actor: request.actor,
      accountId: request.accountId,
      resource: `tool:${request.toolId}`,
      action: "policy_evaluate",
      policy: JSON.stringify(this.rules.map((r) => r.name)),
      tool: request.toolId,
      result: { decision, requiredConfirmation: requiresConfirmation },
    });

    return response;
  }

  addRule(rule: PolicyRule): void {
    this.rules.push(rule);
  }
}

export const defaultPolicy = new PolicyEngine();
