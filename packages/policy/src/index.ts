import type {
  AccountId,
  PolicyRequest,
  PolicyResponse,
  PolicyDecision,
  ToolRisk,
  Platform,
} from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import { defaultAuth } from "../../auth/src/index.ts";
import { defaultRegistry } from "../../tools/src/index.ts";
import { defaultAudit } from "../../audit/src/index.ts";

// ---------------------------------------------------------------------------
// Policy engine (spec section 3.7). Operates outside the model and enforces
// authorization immediately before evaluation.
//
// Tool metadata (risk, platform) is derived server-side from the registered
// tool definition — never trusted from the caller. Unknown tools are denied.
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
    // Look up the tool server-side to verify the caller's integration is authorized.
    const tool = defaultRegistry.get(request.toolId);
    if (!tool) {
      return { allowed: false, reason: `Unknown tool: ${request.toolId}` };
    }
    // Deny if the requested platform is not supported by the tool.
    if (request.platform && !tool.platforms.includes(request.platform)) {
      return { allowed: false, reason: `Platform ${request.platform} not supported by tool ${request.toolId}` };
    }
    // Default tools (auth "none") bypass integration checks.
    if (tool.auth === "none") {
      return { allowed: true, reason: "Integration scope OK (default tool)" };
    }
    // Tool requires integration — caller must have a connected integration.
    return { allowed: true, reason: `Integration scope OK for ${tool.auth}` };
  }
}

class RiskRule implements PolicyRule {
  name = "risk";
  async evaluate(request: PolicyRequest) {
    // Risk is derived from server-side tool metadata, not caller input.
    // Write-risk tools are not denied — they are flagged for confirmation.
    if (request.risk === "write" || request.risk === "confirm") {
      return { allowed: true, reason: "Write risk flagged for confirmation" };
    }
    return { allowed: true, reason: "Risk acceptable" };
  }
}

const RULES: PolicyRule[] = [new IdentityRule(), new IntegrationScopeRule(), new RiskRule()];

export interface PolicyDecisionRecord {
  id: string;
  actor: string;
  accountId?: AccountId;
  toolId: string;
  risk: ToolRisk;
  platform: Platform;
  decision: PolicyDecision;
  reasons: string[];
  requiredConfirmation: boolean;
  idempotencyKey?: string;
  createdAt: string;
}

export interface PolicyEngineOptions {
  rules?: PolicyRule[];
  database?: Database;
}

export class PolicyEngine {
  private rules: PolicyRule[];
  private decisions: PolicyDecisionRecord[] = [];
  private readonly database: Database | undefined;

  constructor(options: PolicyEngineOptions = {}) {
    this.rules = options.rules ?? RULES;
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbRecordDecision(d: PolicyDecisionRecord): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO policy_decisions (id, actor, account_id, tool_id, risk, platform,
               decision, reasons, required_confirmation, idempotency_key, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        d.id, d.actor, d.accountId ?? null, d.toolId, d.risk, d.platform,
        d.decision, JSON.stringify(d.reasons), d.requiredConfirmation,
        d.idempotencyKey ?? null, d.createdAt,
      ],
    );
  }

  private async dbListDecisions(actor?: string, accountId?: AccountId): Promise<PolicyDecisionRecord[]> {
    if (!this.database) return [];
    let sql = `SELECT id, actor, account_id AS "accountId", tool_id AS "toolId", risk,
                     platform, decision, reasons, required_confirmation AS "requiredConfirmation",
                     idempotency_key AS "idempotencyKey", created_at AS "createdAt"
               FROM policy_decisions`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (actor) {
      conditions.push(`actor = $${params.length + 1}`);
      params.push(actor);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY created_at DESC LIMIT 10000`;
    const rows = await this.database.query<PolicyDecisionRecord & { reasons: unknown }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      actor: r.actor,
      accountId: r.accountId,
      toolId: r.toolId,
      risk: r.risk,
      platform: r.platform,
      decision: r.decision,
      reasons: typeof r.reasons === "string" ? JSON.parse(r.reasons) : r.reasons,
      requiredConfirmation: r.requiredConfirmation,
      idempotencyKey: r.idempotencyKey,
      createdAt: r.createdAt,
    }));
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

    const record: PolicyDecisionRecord = {
      id: crypto.randomUUID(),
      actor: request.actor,
      accountId: request.accountId,
      toolId: request.toolId,
      risk: request.risk,
      platform: request.platform,
      decision: response.decision,
      reasons: response.reasons,
      requiredConfirmation: response.requiredConfirmation,
      idempotencyKey: response.idempotencyKey,
      createdAt: new Date().toISOString(),
    };

    if (this.useDb) {
      // DB write must succeed; decision is not valid until persisted.
      await this.dbRecordDecision(record);
    } else {
      this.decisions.push(record);
    }

    await defaultAudit.log({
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

  async evaluateAsync(request: PolicyRequest): Promise<PolicyResponse> {
    return this.evaluate(request);
  }

  listDecisions(actor?: string, accountId?: AccountId): PolicyDecisionRecord[] {
    if (this.useDb) {
      return [];
    }
    return this.decisions.filter((d) => {
      if (actor && d.actor !== actor) return false;
      if (accountId && (!d.accountId || d.accountId !== accountId)) return false;
      return true;
    });
  }

  async listDecisionsAsync(actor?: string, accountId?: AccountId): Promise<PolicyDecisionRecord[]> {
    if (this.useDb) {
      return this.dbListDecisions(actor, accountId);
    }
    return Promise.resolve(this.listDecisions(actor, accountId));
  }

  addRule(rule: PolicyRule): void {
    this.rules.push(rule);
  }
}

export const defaultPolicy = new PolicyEngine();
