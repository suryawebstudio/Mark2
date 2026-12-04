import { z } from "zod";
import type { UserId, ActionId } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Approval workflow (spec sections 3.7, 3.8, 5)
// Consequential writes need a unique action ID + idempotency key.
// Approval states: pending, approved, rejected, expired, escalated.
// ---------------------------------------------------------------------------

export const ApprovalRequestSchema = z.object({
  actionId: z.string().uuid(),
  actor: z.string(),
  accountId: z.string().uuid().optional(),
  action: z.string(),
  consequence: z.string(),
  risk: z.string(),
  idempotencyKey: z.string(),
  requestedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  context: z.any().default({}),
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
// Approval manager
// ---------------------------------------------------------------------------

export class ApprovalManager {
  private requests = new Map<string, { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision }>();

  create(request: ApprovalRequest): ApprovalRequest {
    this.requests.set(request.actionId, {
      request,
      state: "pending",
    });
    return request;
  }

  get(actionId: string): { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision } | undefined {
    return this.requests.get(actionId);
  }

  decide(actionId: string, decision: ApprovalDecision): ApprovalDecision | undefined {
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

  listPending(): Array<{ request: ApprovalRequest; state: ApprovalState }> {
    return Array.from(this.requests.values())
      .filter((e) => e.state === "pending")
      .map((e) => ({ request: e.request, state: e.state }));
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
  evidence: z.array(z.any()).default([]),
  actionsAttempted: z.array(z.any()).default([]),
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
    evidence?: any[];
    actionsAttempted?: any[];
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
