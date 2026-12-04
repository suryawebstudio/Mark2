import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import type { AuditLogger } from "../../audit/src/index.ts";

// ---------------------------------------------------------------------------
// Approval workflow (spec sections 3.7, 3.8, 5)
// Consequential writes need a unique action ID + idempotency key.
// Approval states: pending, approved, rejected, expired, escalated.
// ---------------------------------------------------------------------------

export const ApprovalRequestSchema = z.object({
  actionId: z.string().uuid(),
  actor: z.string(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  action: z.string(),
  consequence: z.string(),
  risk: z.string(),
  idempotencyKey: z.string(),
  requestedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  context: z.unknown().default({}),
});
export type ApprovalRequest = z.infer<typeof ApprovalRequestSchema>;

export const ApprovalDecisionSchema = z.object({
  id: z.string().uuid(),
  actionId: z.string().uuid(),
  decision: z.enum(["approved", "rejected", "escalated"]),
  decidedBy: z.string(),
  decidedAt: z.string().datetime(),
  reason: z.string().optional(),
});
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const ApprovalStateSchema = z.enum(["pending", "approved", "rejected", "expired", "escalated"]);
export type ApprovalState = z.infer<typeof ApprovalStateSchema>;

// ---------------------------------------------------------------------------
// Approval manager with dual-mode persistence (PostgreSQL + in-memory Maps)
// ---------------------------------------------------------------------------

export interface ApprovalOptions {
  database?: Database;
  auditLogger?: AuditLogger;
}

export class ApprovalManager {
  private requests = new Map<string, { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision }>();
  private readonly database: Database | undefined;
  private readonly auditLogger: AuditLogger | undefined;

  constructor(options: ApprovalOptions = {}) {
    this.database = options.database;
    this.auditLogger = options.auditLogger;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbCreateRequest(request: ApprovalRequest): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO approval_requests (action_id, actor, account_id, action, consequence,
               risk, idempotency_key, requested_at, expires_at, context, state)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        request.actionId, request.actor, request.accountId ?? null, request.action,
        request.consequence, request.risk, request.idempotencyKey, request.requestedAt,
        request.expiresAt, JSON.stringify(request.context), "pending",
      ],
    );
  }

  private async dbGetRequest(actionId: string): Promise<{ request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision } | null> {
    if (!this.database) return null;
    const rows = await this.database.query<{
      actionId: string; actor: string; accountId?: string; action: string;
      consequence: string; risk: string; idempotencyKey: string;
      requestedAt: string; expiresAt: string; context: unknown; state: string;
    }>(
      `SELECT action_id AS "actionId", actor, account_id AS "accountId", action, consequence,
               risk, idempotency_key AS "idempotencyKey", requested_at AS "requestedAt",
               expires_at AS "expiresAt", context, state
       FROM approval_requests WHERE action_id = $1`,
      [actionId],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      request: {
        actionId: r.actionId,
        actor: r.actor,
        accountId: r.accountId,
        action: r.action,
        consequence: r.consequence,
        risk: r.risk,
        idempotencyKey: r.idempotencyKey,
        requestedAt: r.requestedAt,
        expiresAt: r.expiresAt,
        context: typeof r.context === "string" ? JSON.parse(r.context) : r.context,
      },
      state: r.state as ApprovalState,
    };
  }

  private async dbUpdateRequestState(actionId: string, state: ApprovalState, decision?: ApprovalDecision): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE approval_requests SET state = $2 WHERE action_id = $1`,
      [actionId, state],
    );
    if (decision) {
      await this.database.query(
        `INSERT INTO approval_decisions (id, action_id, decision, decided_by, decided_at, reason)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [decision.id, actionId, decision.decision, decision.decidedBy, decision.decidedAt, decision.reason ?? null],
      );
    }
  }

  private async dbListPending(): Promise<Array<{ request: ApprovalRequest; state: ApprovalState }>> {
    if (!this.database) return [];
    const rows = await this.database.query<{
      actionId: string; actor: string; accountId?: string; action: string;
      consequence: string; risk: string; idempotencyKey: string;
      requestedAt: string; expiresAt: string; context: unknown; state: string;
    }>(
      `SELECT action_id AS "actionId", actor, account_id AS "accountId", action, consequence,
               risk, idempotency_key AS "idempotencyKey", requested_at AS "requestedAt",
               expires_at AS "expiresAt", context, state
       FROM approval_requests WHERE state = 'pending'
       AND expires_at > NOW()
       ORDER BY requested_at ASC`,
    );
    return rows.map((r) => ({
      request: {
        actionId: r.actionId,
        actor: r.actor,
        accountId: r.accountId,
        action: r.action,
        consequence: r.consequence,
        risk: r.risk,
        idempotencyKey: r.idempotencyKey,
        requestedAt: r.requestedAt,
        expiresAt: r.expiresAt,
        context: typeof r.context === "string" ? JSON.parse(r.context) : r.context,
      },
      state: r.state as ApprovalState,
    }));
  }

  private async dbFindByIdempotencyKey(idempotencyKey: string): Promise<string | null> {
    if (!this.database) return null;
    const rows = await this.database.query<{ actionId: string }>(
      "SELECT action_id AS \"actionId\" FROM approval_requests WHERE idempotency_key = $1",
      [idempotencyKey],
    );
    return rows.length > 0 ? rows[0].actionId : null;
  }

  // ------------------------------------------------------------------
  // Create an approval request. Idempotency: same idempotencyKey returns existing actionId.
  // ------------------------------------------------------------------

  create(request: ApprovalRequest): ApprovalRequest {
    if (this.useDb) {
      // Async creation handled by createAsync; sync wrapper returns the request.
      void this.dbCreateRequest(request);
    } else {
      // Check idempotency in-memory
      const existing = Array.from(this.requests.values()).find(
        (e) => e.request.idempotencyKey === request.idempotencyKey,
      );
      if (existing) return existing.request;
      this.requests.set(request.actionId, { request, state: "pending" });
    }
    if (this.auditLogger) {
      void this.auditLogger.log({
        actor: request.actor,
        accountId: request.accountId as AccountId | undefined,
        resource: `approval:${request.actionId}`,
        action: "create",
        result: { ok: true, action: request.action, risk: request.risk },
      });
    }
    return request;
  }

  /** Asynchronously create an approval request with idempotency check (works in both modes). */
  async createAsync(request: ApprovalRequest): Promise<ApprovalRequest> {
    if (this.useDb) {
      const existingActionId = await this.dbFindByIdempotencyKey(request.idempotencyKey);
      if (existingActionId) {
        const existing = await this.dbGetRequest(existingActionId);
        if (existing) return existing.request;
      }
      await this.dbCreateRequest(request);
    } else {
      const existing = Array.from(this.requests.values()).find(
        (e) => e.request.idempotencyKey === request.idempotencyKey,
      );
      if (existing) return existing.request;
      this.requests.set(request.actionId, { request, state: "pending" });
    }
    if (this.auditLogger) {
      await this.auditLogger.log({
        actor: request.actor,
        accountId: request.accountId as AccountId | undefined,
        resource: `approval:${request.actionId}`,
        action: "create",
        result: { ok: true, action: request.action, risk: request.risk },
      });
    }
    return request;
  }

  get(actionId: string): { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision } | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.requests.get(actionId);
  }

  /** Asynchronously get an approval request (works in both modes). */
  async getAsync(actionId: string): Promise<{ request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision } | undefined> {
    if (this.useDb) {
      const entry = await this.dbGetRequest(actionId);
      return entry ?? undefined;
    }
    return this.get(actionId);
  }

  decide(actionId: string, decision: ApprovalDecision): ApprovalDecision | undefined {
    if (this.useDb) {
      return undefined;
    }
    const entry = this.requests.get(actionId);
    if (!entry) return undefined;
    if (entry.state !== "pending") {
      throw new Error(`Action ${actionId} already ${entry.state}`);
    }
    entry.state = decision.decision === "escalated" ? "escalated" : (decision.decision as ApprovalState);
    entry.decision = decision;
    this.requests.set(actionId, entry);
    return decision;
  }

  /** Asynchronously decide an approval request (works in both modes). */
  async decideAsync(actionId: string, decision: ApprovalDecision): Promise<ApprovalDecision | undefined> {
    if (this.useDb) {
      const entry = await this.dbGetRequest(actionId);
      if (!entry) return undefined;
      if (entry.state !== "pending") {
        throw new Error(`Action ${actionId} already ${entry.state}`);
      }
      await this.dbUpdateRequestState(actionId, decision.decision === "escalated" ? "escalated" : (decision.decision as ApprovalState), decision);
      return decision;
    }
    return this.decide(actionId, decision);
  }

  approve(actionId: string, decidedBy: string, reason?: string): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "approved",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    })!;
  }

  async approveAsync(actionId: string, decidedBy: string, reason?: string): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "approved",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    });
    if (!decision) throw new Error(`Action ${actionId} not found`);
    if (this.auditLogger) {
      // Need to look up the actor; best effort from request
      const entry = await this.getAsync(actionId);
      await this.auditLogger.log({
        actor: decidedBy,
        accountId: entry?.request.accountId as AccountId | undefined,
        resource: `approval:${actionId}`,
        action: "approve",
        result: { ok: true, decision: "approved", reason },
      });
    }
    return decision;
  }

  reject(actionId: string, decidedBy: string, reason?: string): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "rejected",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    })!;
  }

  async rejectAsync(actionId: string, decidedBy: string, reason?: string): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "rejected",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    });
    if (!decision) throw new Error(`Action ${actionId} not found`);
    if (this.auditLogger) {
      const entry = await this.getAsync(actionId);
      await this.auditLogger.log({
        actor: decidedBy,
        accountId: entry?.request.accountId as AccountId | undefined,
        resource: `approval:${actionId}`,
        action: "reject",
        result: { ok: true, decision: "rejected", reason },
      });
    }
    return decision;
  }

  escalate(actionId: string, decidedBy: string, reason?: string): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "escalated",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    })!;
  }

  async escalateAsync(actionId: string, decidedBy: string, reason?: string): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "escalated",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    });
    if (!decision) throw new Error(`Action ${actionId} not found`);
    if (this.auditLogger) {
      const entry = await this.getAsync(actionId);
      await this.auditLogger.log({
        actor: decidedBy,
        accountId: entry?.request.accountId as AccountId | undefined,
        resource: `approval:${actionId}`,
        action: "escalate",
        result: { ok: true, decision: "escalated", reason },
      });
    }
    return decision;
  }

  listPending(): Array<{ request: ApprovalRequest; state: ApprovalState }> {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.requests.values())
      .filter((e) => e.state === "pending")
      .map((e) => ({ request: e.request, state: e.state }));
  }

  async listPendingAsync(): Promise<Array<{ request: ApprovalRequest; state: ApprovalState }>> {
    if (this.useDb) {
      return this.dbListPending();
    }
    return Promise.resolve(this.listPending());
  }

  // ------------------------------------------------------------------
  // Expiry: mark pending approvals past their expiresAt as expired.
  // ------------------------------------------------------------------

  expirePending(): string[] {
    if (this.useDb) {
      return [];
    }
    const now = new Date().toISOString();
    const expired: string[] = [];
    for (const [actionId, entry] of this.requests) {
      if (entry.state === "pending" && entry.request.expiresAt < now) {
        entry.state = "expired";
        this.requests.set(actionId, entry);
        expired.push(actionId);
      }
    }
    return expired;
  }

  async expirePendingAsync(): Promise<string[]> {
    if (this.useDb) {
      // DB expiry handled by SQL WHERE expires_at > NOW() in listPendingAsync.
      return [];
    }
    return this.expirePending();
  }
}

export const defaultApprovals = new ApprovalManager();

// ---------------------------------------------------------------------------
// Human handoff / escalation (spec sections 3.8, 17)
// Preserve context: goal, identity refs, evidence, actions attempted, status,
// missing info, reason for escalation. Human should not repeat the situation.
// ---------------------------------------------------------------------------

export const HandoffContextSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  goal: z.string(),
  identityReferences: z.array(z.string()).default([]),
  evidence: z.array(z.unknown()).default([]),
  actionsAttempted: z.array(z.unknown()).default([]),
  currentStatus: z.string(),
  missingInformation: z.array(z.string()).default([]),
  reason: z.string(),
  createdAt: z.string().datetime(),
  resolved: z.boolean().default(false),
});
export type HandoffContext = z.infer<typeof HandoffContextSchema>;

export const SupportTicketSchema = z.object({
  id: z.string().uuid(),
  handoffId: z.string().uuid(),
  userId: z.string().uuid(),
  team: z.string(),
  summary: z.string(),
  priority: z.enum(["low", "medium", "high", "urgent"]).default("medium"),
  status: z.enum(["open", "in_progress", "resolved", "closed"]).default("open"),
  createdAt: z.string().datetime(),
});
export type SupportTicket = z.infer<typeof SupportTicketSchema>;

export class HandoffManager {
  private handoffs = new Map<string, HandoffContext>();
  private tickets = new Map<string, SupportTicket>();

  createHandoff(input: {
    userId: UserId;
    goal: string;
    identityReferences?: string[];
    evidence?: unknown[];
    actionsAttempted?: unknown[];
    currentStatus: string;
    missingInformation?: string[];
    reason: string;
  }): HandoffContext {
    const handoff: HandoffContext = {
      id: crypto.randomUUID(),
      userId: input.userId,
      goal: input.goal,
      identityReferences: input.identityReferences ?? [],
      evidence: input.evidence ?? [],
      actionsAttempted: input.actionsAttempted ?? [],
      currentStatus: input.currentStatus,
      missingInformation: input.missingInformation ?? [],
      reason: input.reason,
      createdAt: new Date().toISOString(),
      resolved: false,
    };
    this.handoffs.set(handoff.id, handoff);
    return handoff;
  }

  getHandoff(id: string): HandoffContext | undefined {
    return this.handoffs.get(id);
  }

  listHandoffs(userId: UserId): HandoffContext[] {
    return Array.from(this.handoffs.values()).filter((h) => h.userId === userId);
  }

  resolveHandoff(id: string): HandoffContext | undefined {
    const h = this.handoffs.get(id);
    if (!h) return undefined;
    h.resolved = true;
    this.handoffs.set(id, h);
    return h;
  }

  // Create a support ticket through an authorized integration (spec section 17).
  createTicket(input: {
    handoffId: string;
    userId: UserId;
    team: string;
    summary: string;
    priority?: "low" | "medium" | "high" | "urgent";
  }): SupportTicket {
    const handoff = this.handoffs.get(input.handoffId);
    if (!handoff) throw new Error(`Handoff not found: ${input.handoffId}`);
    const ticket: SupportTicket = {
      id: crypto.randomUUID(),
      handoffId: input.handoffId,
      userId: input.userId,
      team: input.team,
      summary: input.summary,
      priority: input.priority ?? "medium",
      status: "open",
      createdAt: new Date().toISOString(),
    };
    this.tickets.set(ticket.id, ticket);
    return ticket;
  }

  listTickets(userId: UserId): SupportTicket[] {
    return Array.from(this.tickets.values()).filter((t) => t.userId === userId);
  }
}

export const defaultHandoff = new HandoffManager();
