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
  sessionId: z.string().optional(), // session binding
  deviceId: z.string().optional(), // device binding
  taskId: z.string().optional(), // task/execution binding
  toolId: z.string().optional(), // tool binding
  toolVersion: z.string().optional(), // immutable tool version
  inputHash: z.string().optional(), // normalized input hash
  recipient: z.string().optional(), // exact recipient
  destination: z.string().optional(), // exact destination
  content: z.string().optional(), // exact content
  attachments: z.array(z.string()).optional(), // exact attachments
  amount: z.string().optional(), // exact amount
  currency: z.string().optional(), // exact currency
  policyDecisionHash: z.string().optional(), // policy decision hash
  action: z.string(),
  consequence: z.string(),
  risk: z.string(),
  idempotencyKey: z.string(),
  requestedAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  context: z.unknown().default({}).optional(),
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

export const ApprovalStateSchema = z.enum(["pending", "approved", "rejected", "expired", "escalated", "consumed"]);
export type ApprovalState = z.infer<typeof ApprovalStateSchema>;

// ---------------------------------------------------------------------------
// Approval manager with dual-mode persistence (PostgreSQL + in-memory Maps)
// ---------------------------------------------------------------------------

export interface ApprovalOptions {
  database?: Database;
  auditLogger?: AuditLogger;
}

export class ApprovalManager {
  private requests = new Map<string, { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision; consumedAt?: string; consumedBy?: string }>();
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
      `INSERT INTO approval_requests (action_id, actor, account_id, session_id, device_id,
                 task_id, tool_id, tool_version, input_hash, recipient, destination,
                 content, attachments, amount, currency, policy_decision_hash,
                 action, consequence, risk, idempotency_key, requested_at, expires_at, context, state)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                $17, $18, $19, $20, $21, $22, $23, 'pending')`,
      [
        request.actionId, request.actor, request.accountId ?? null,
        request.sessionId ?? null, request.deviceId ?? null,
        request.taskId ?? null, request.toolId ?? null, request.toolVersion ?? null,
        request.inputHash ?? null, request.recipient ?? null, request.destination ?? null,
        request.content ?? null, JSON.stringify(request.attachments ?? []),
        request.amount ?? null, request.currency ?? null, request.policyDecisionHash ?? null,
        request.action, request.consequence, request.risk, request.idempotencyKey,
        request.requestedAt, request.expiresAt, JSON.stringify(request.context),
      ],
    );
  }

  private async dbGetRequest(actionId: string): Promise<{ request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision } | null> {
    if (!this.database) return null;
    const rows = await this.database.query<{
      actionId: string; actor: string; accountId?: string; sessionId?: string; deviceId?: string;
      taskId?: string; toolId?: string; toolVersion?: string; inputHash?: string;
      recipient?: string; destination?: string; content?: string; attachments?: unknown;
      amount?: string; currency?: string; policyDecisionHash?: string;
      action: string; consequence: string; risk: string; idempotencyKey: string;
      requestedAt: string; expiresAt: string; context: unknown; state: string;
    }>(
      `SELECT action_id AS "actionId", actor, account_id AS "accountId", session_id AS "sessionId",
                 device_id AS "deviceId", task_id AS "taskId", tool_id AS "toolId",
                 tool_version AS "toolVersion", input_hash AS "inputHash", recipient,
                 destination, content, attachments, amount, currency,
                 policy_decision_hash AS "policyDecisionHash",
                 action, consequence,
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
        sessionId: r.sessionId,
        deviceId: r.deviceId,
        taskId: r.taskId,
        toolId: r.toolId,
        toolVersion: r.toolVersion,
        inputHash: r.inputHash,
        recipient: r.recipient,
        destination: r.destination,
        content: r.content,
        attachments: typeof r.attachments === "string" ? JSON.parse(r.attachments) : (r.attachments ?? []),
        amount: r.amount,
        currency: r.currency,
        policyDecisionHash: r.policyDecisionHash,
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

  private async dbConsumeApproval(actionId: string, accountId: AccountId | null, actor: string): Promise<{ request: ApprovalRequest; state: ApprovalState; consumedAt: string; consumedBy: string } | null> {
    if (!this.database) return null;
    const rows = await this.database.query<{
      actionId: string; actor: string; accountId?: string; action: string;
      consequence: string; risk: string; idempotencyKey: string;
      requestedAt: string; expiresAt: string; context: unknown; state: string;
      consumedAt: string; consumedBy: string;
    }>(
      `UPDATE approval_requests
       SET state = 'consumed', consumed_at = NOW(), consumed_by = $3
       WHERE action_id = $1
         AND account_id = $2
         AND state = 'approved'
         AND expires_at > NOW()
         AND consumed_at IS NULL
       RETURNING action_id AS "actionId", actor, account_id AS "accountId", action, consequence,
                risk, idempotency_key AS "idempotencyKey", requested_at AS "requestedAt",
                expires_at AS "expiresAt", context, state, consumed_at AS "consumedAt",
                consumed_by AS "consumedBy"`,
      [actionId, accountId, actor],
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
      consumedAt: r.consumedAt,
      consumedBy: r.consumedBy,
    };
  }

  private async dbListPending(userId?: UserId, accountId?: AccountId): Promise<Array<{ request: ApprovalRequest; state: ApprovalState }>> {
    if (!this.database) return [];
    let sql = `SELECT action_id AS "actionId", actor, account_id AS "accountId", action, consequence,
                 risk, idempotency_key AS "idempotencyKey", requested_at AS "requestedAt",
                 expires_at AS "expiresAt", context, state
        FROM approval_requests WHERE state = 'pending'
        AND expires_at > NOW()`;
    const params: unknown[] = [];
    if (userId) {
      sql += ` AND actor = $${params.length + 1}`;
      params.push(userId);
    }
    if (accountId) {
      sql += ` AND account_id = $${params.length + 1}`;
      params.push(accountId);
    }
    sql += ` ORDER BY requested_at ASC`;
    const rows = await this.database.query<{
      actionId: string; actor: string; accountId?: string; action: string;
      consequence: string; risk: string; idempotencyKey: string;
      requestedAt: string; expiresAt: string; context: unknown; state: string;
    }>(sql, params);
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

  decide(actionId: string, decision: ApprovalDecision, accountId?: AccountId): ApprovalDecision | undefined {
    if (this.useDb) {
      return undefined;
    }
    const entry = this.requests.get(actionId);
    if (!entry) return undefined;
    if (entry.state !== "pending") {
      throw new Error(`Action ${actionId} already ${entry.state}`);
    }
    if (accountId && (!entry.request.accountId || entry.request.accountId !== accountId)) {
      throw new Error(`Account mismatch for action ${actionId}`);
    }
    entry.state = decision.decision === "escalated" ? "escalated" : (decision.decision as ApprovalState);
    entry.decision = decision;
    this.requests.set(actionId, entry);
    return decision;
  }

  /** Asynchronously decide an approval request (works in both modes). */
  async decideAsync(actionId: string, decision: ApprovalDecision, accountId?: AccountId): Promise<ApprovalDecision | undefined> {
    if (this.useDb) {
      const entry = await this.dbGetRequest(actionId);
      if (!entry) return undefined;
      if (entry.state !== "pending") {
        throw new Error(`Action ${actionId} already ${entry.state}`);
      }
      if (accountId && (!entry.request.accountId || entry.request.accountId !== accountId)) {
        throw new Error(`Account mismatch for action ${actionId}`);
      }
      await this.dbUpdateRequestState(actionId, decision.decision === "escalated" ? "escalated" : (decision.decision as ApprovalState), decision);
      return decision;
    }
    return this.decide(actionId, decision, accountId);
  }

  approve(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "approved",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId)!;
  }

  async approveAsync(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "approved",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId);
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

  reject(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "rejected",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId)!;
  }

  async rejectAsync(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "rejected",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId);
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

  escalate(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): ApprovalDecision {
    return this.decide(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "escalated",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId)!;
  }

  async escalateAsync(actionId: string, decidedBy: string, reason?: string, accountId?: AccountId): Promise<ApprovalDecision> {
    const decision = await this.decideAsync(actionId, {
      id: crypto.randomUUID(),
      actionId,
      decision: "escalated",
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    }, accountId);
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

  // ------------------------------------------------------------------
  // Get a specific approval by action ID (not pending-only listing).
  // ------------------------------------------------------------------

  getApprovalForAction(actionId: string): { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision; consumedAt?: string; consumedBy?: string } | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.requests.get(actionId);
  }

  async getApprovalForActionAsync(actionId: string): Promise<{ request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision; consumedAt?: string; consumedBy?: string } | undefined> {
    if (this.useDb) {
      const entry = await this.dbGetRequest(actionId);
      if (!entry) return undefined;
      return {
        ...entry,
        consumedAt: undefined, // DB entries don't track consumption in memory
        consumedBy: undefined,
      };
    }
    return this.getApprovalForAction(actionId);
  }

  // ------------------------------------------------------------------
  // Atomically consume an approved approval. Only one consumer succeeds.
  // Equivalent SQL: UPDATE approval_requests SET state='consumed',
  // consumed_at=NOW(), consumed_by=$3 WHERE action_id=$1 AND account_id=$2
  //   AND state='approved' AND expires_at > NOW() AND consumed_at IS NULL
  // RETURNING *;
  // ------------------------------------------------------------------

  consumeApproval(actionId: string, actor: string, accountId?: AccountId): { request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision; consumedAt?: string; consumedBy?: string } | undefined {
    if (this.useDb) {
      return undefined;
    }
    const entry = this.requests.get(actionId);
    if (!entry) return undefined;
    // Atomic check-and-consume: must be approved, not expired, not already consumed.
    if (entry.state !== "approved") return undefined;
    if (entry.request.expiresAt < new Date().toISOString()) {
      entry.state = "expired";
      this.requests.set(actionId, entry);
      return undefined;
    }
    if (entry.consumedAt) return undefined; // already consumed
    if (accountId && (!entry.request.accountId || entry.request.accountId !== accountId)) return undefined;

    const now = new Date().toISOString();
    entry.state = "consumed";
    entry.consumedAt = now;
    entry.consumedBy = actor;
    this.requests.set(actionId, entry);

    if (this.auditLogger) {
      void this.auditLogger.log({
        actor,
        accountId: entry.request.accountId as AccountId | undefined,
        resource: `approval:${actionId}`,
        action: "consume",
        result: { ok: true, action: entry.request.action },
      });
    }
    return entry;
  }

  async consumeApprovalAsync(actionId: string, actor: string, accountId?: AccountId): Promise<{ request: ApprovalRequest; state: ApprovalState; decision?: ApprovalDecision; consumedAt?: string; consumedBy?: string } | undefined> {
    if (this.useDb) {
      // Atomic conditional update in PostgreSQL.
      const db = this.database!;
      const rows = await db.query<{
        actionId: string; actor: string; accountId?: string; action: string;
        consequence: string; risk: string; idempotencyKey: string;
        requestedAt: string; expiresAt: string; context: unknown; state: string;
        consumedAt: string; consumedBy: string;
      }>(
        `UPDATE approval_requests
         SET state = 'consumed', consumed_at = NOW(), consumed_by = $3
         WHERE action_id = $1
           AND account_id = $2
           AND state = 'approved'
           AND expires_at > NOW()
           AND consumed_at IS NULL
         RETURNING action_id AS "actionId", actor, account_id AS "accountId", action, consequence,
                  risk, idempotency_key AS "idempotencyKey", requested_at AS "requestedAt",
                  expires_at AS "expiresAt", context, state, consumed_at AS "consumedAt",
                  consumed_by AS "consumedBy"`,
        [actionId, accountId ?? null, actor],
      );
      if (rows.length === 0) return undefined;
      const r = rows[0]!;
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
        consumedAt: r.consumedAt,
        consumedBy: r.consumedBy,
      };
    }
    return this.consumeApproval(actionId, actor, accountId);
  }

  // ------------------------------------------------------------------
  // Revoke an approval (only pending or approved can be revoked).
  // ------------------------------------------------------------------

  revokeApproval(actionId: string, actor: string, accountId?: AccountId): boolean {
    if (this.useDb) {
      return false;
    }
    const entry = this.requests.get(actionId);
    if (!entry) return false;
    if (entry.state !== "pending" && entry.state !== "approved") return false;
    if (accountId && (!entry.request.accountId || entry.request.accountId !== accountId)) return false;

    entry.state = "rejected";
    entry.decision = {
      id: crypto.randomUUID(),
      actionId,
      decision: "rejected",
      decidedBy: actor,
      decidedAt: new Date().toISOString(),
      reason: "revoked",
    };
    this.requests.set(actionId, entry);
    return true;
  }

  async revokeApprovalAsync(actionId: string, actor: string, accountId?: AccountId): Promise<boolean> {
    if (this.useDb) {
      const db = this.database!;
      const result = await db.query(
        `UPDATE approval_requests SET state = 'rejected'
         WHERE action_id = $1
           AND account_id = $2
           AND (state = 'pending' OR state = 'approved')
         RETURNING action_id`,
        [actionId, accountId ?? null],
      );
      return result.length > 0;
    }
    return this.revokeApproval(actionId, actor, accountId);
  }

  // ------------------------------------------------------------------
  // Expire a single approval by action ID.
  // ------------------------------------------------------------------

  expireApproval(actionId: string): boolean {
    if (this.useDb) {
      return false;
    }
    const entry = this.requests.get(actionId);
    if (!entry) return false;
    if (entry.state !== "pending") return false;
    if (entry.request.expiresAt < new Date().toISOString()) {
      entry.state = "expired";
      this.requests.set(actionId, entry);
      return true;
    }
    return false;
  }

  async expireApprovalAsync(actionId: string): Promise<boolean> {
    if (this.useDb) {
      // DB expiry handled by SQL WHERE expires_at > NOW() in listPendingAsync.
      return false;
    }
    return this.expireApproval(actionId);
  }

  listPending(userId?: UserId, accountId?: AccountId): Array<{ request: ApprovalRequest; state: ApprovalState }> {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.requests.values())
      .filter((e) => {
        if (e.state !== "pending") return false;
        if (userId && e.request.actor !== userId) return false;
        if (accountId && (!e.request.accountId || e.request.accountId !== accountId)) return false;
        return true;
      })
      .map((e) => ({ request: e.request, state: e.state }));
  }

  async listPendingAsync(userId?: UserId, accountId?: AccountId): Promise<Array<{ request: ApprovalRequest; state: ApprovalState }>> {
    if (this.useDb) {
      return this.dbListPending(userId, accountId);
    }
    return Promise.resolve(this.listPending(userId, accountId));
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
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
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
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  team: z.string(),
  summary: z.string(),
  priority: z.enum(["low", "medium", "high", "urgent"]).default("medium"),
  status: z.enum(["open", "in_progress", "resolved", "closed"]).default("open"),
  createdAt: z.string().datetime(),
});
export type SupportTicket = z.infer<typeof SupportTicketSchema>;

// ---------------------------------------------------------------------------
// Handoff manager with dual-mode persistence (PostgreSQL + in-memory Maps)
// ---------------------------------------------------------------------------

export interface HandoffOptions {
  database?: Database;
  auditLogger?: AuditLogger;
}

export class HandoffManager {
  private handoffs = new Map<string, HandoffContext>();
  private tickets = new Map<string, SupportTicket>();
  private readonly database: Database | undefined;
  private readonly auditLogger: AuditLogger | undefined;

  constructor(options: HandoffOptions = {}) {
    this.database = options.database;
    this.auditLogger = options.auditLogger;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbCreateHandoff(handoff: HandoffContext): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO handoff_contexts (id, user_id, account_id, goal, identity_references,
               evidence, actions_attempted, current_status, missing_information,
               reason, created_at, resolved)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        handoff.id, handoff.userId, handoff.accountId ?? null, handoff.goal,
        JSON.stringify(handoff.identityReferences), JSON.stringify(handoff.evidence),
        JSON.stringify(handoff.actionsAttempted), handoff.currentStatus,
        JSON.stringify(handoff.missingInformation), handoff.reason,
        handoff.createdAt, handoff.resolved,
      ],
    );
  }

  private async dbGetHandoff(id: string): Promise<HandoffContext | null> {
    if (!this.database) return null;
    const rows = await this.database.query<HandoffContext & {
      user_id: string; account_id?: string; identity_references: unknown;
      evidence: unknown; actions_attempted: unknown; missing_information: unknown;
    }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", goal,
               identity_references AS "identityReferences", evidence,
               actions_attempted AS "actionsAttempted", current_status AS "currentStatus",
               missing_information AS "missingInformation", reason, created_at AS "createdAt",
               resolved
        FROM handoff_contexts WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      goal: r.goal,
      identityReferences: typeof r.identityReferences === "string" ? JSON.parse(r.identityReferences) : r.identityReferences,
      evidence: typeof r.evidence === "string" ? JSON.parse(r.evidence) : r.evidence,
      actionsAttempted: typeof r.actionsAttempted === "string" ? JSON.parse(r.actionsAttempted) : r.actionsAttempted,
      currentStatus: r.currentStatus,
      missingInformation: typeof r.missingInformation === "string" ? JSON.parse(r.missingInformation) : r.missingInformation,
      reason: r.reason,
      createdAt: r.createdAt,
      resolved: r.resolved,
    };
  }

  private async dbListHandoffs(userId: UserId, accountId?: AccountId): Promise<HandoffContext[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", goal,
                     identity_references AS "identityReferences", evidence,
                     actions_attempted AS "actionsAttempted", current_status AS "currentStatus",
                     missing_information AS "missingInformation", reason, created_at AS "createdAt",
                     resolved
               FROM handoff_contexts WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<HandoffContext & {
      user_id: string; account_id?: string; identity_references: unknown;
      evidence: unknown; actions_attempted: unknown; missing_information: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      goal: r.goal,
      identityReferences: typeof r.identityReferences === "string" ? JSON.parse(r.identityReferences) : r.identityReferences,
      evidence: typeof r.evidence === "string" ? JSON.parse(r.evidence) : r.evidence,
      actionsAttempted: typeof r.actionsAttempted === "string" ? JSON.parse(r.actionsAttempted) : r.actionsAttempted,
      currentStatus: r.currentStatus,
      missingInformation: typeof r.missingInformation === "string" ? JSON.parse(r.missingInformation) : r.missingInformation,
      reason: r.reason,
      createdAt: r.createdAt,
      resolved: r.resolved,
    }));
  }

  private async dbUpdateHandoff(handoff: HandoffContext): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE handoff_contexts SET user_id=$2, account_id=$3, goal=$4,
               identity_references=$5, evidence=$6, actions_attempted=$7,
               current_status=$8, missing_information=$9, reason=$10,
               resolved=$11 WHERE id = $1`,
      [
        handoff.id, handoff.userId, handoff.accountId ?? null, handoff.goal,
        JSON.stringify(handoff.identityReferences), JSON.stringify(handoff.evidence),
        JSON.stringify(handoff.actionsAttempted), handoff.currentStatus,
        JSON.stringify(handoff.missingInformation), handoff.reason, handoff.resolved,
      ],
    );
  }

  private async dbCreateTicket(ticket: SupportTicket): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO support_tickets (id, handoff_id, user_id, account_id, team,
               summary, priority, status, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        ticket.id, ticket.handoffId, ticket.userId, ticket.accountId ?? null,
        ticket.team, ticket.summary, ticket.priority, ticket.status, ticket.createdAt,
      ],
    );
  }

  private async dbListTickets(userId: UserId, accountId?: AccountId): Promise<SupportTicket[]> {
    if (!this.database) return [];
    let sql = `SELECT id, handoff_id AS "handoffId", user_id AS "userId",
                     account_id AS "accountId", team, summary, priority, status,
                     created_at AS "createdAt"
               FROM support_tickets WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<SupportTicket & {
      user_id: string; account_id?: string;
    }>(sql, params);
    return rows;
  }

  // ------------------------------------------------------------------
  // Create a handoff. Tenant isolation via accountId.
  // ------------------------------------------------------------------

  createHandoff(input: {
    userId: UserId;
    accountId?: AccountId;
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
      accountId: input.accountId,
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
    if (this.useDb) {
      void this.dbCreateHandoff(handoff);
    } else {
      this.handoffs.set(handoff.id, handoff);
    }
    if (this.auditLogger) {
      void this.auditLogger.log({
        actor: input.userId,
        accountId: input.accountId,
        resource: `handoff:${handoff.id}`,
        action: "create_handoff",
        result: { ok: true, goal: input.goal },
      });
    }
    return handoff;
  }

  /** Asynchronously create a handoff (works in both modes). */
  async createHandoffAsync(input: {
    userId: UserId;
    accountId?: AccountId;
    goal: string;
    identityReferences?: string[];
    evidence?: unknown[];
    actionsAttempted?: unknown[];
    currentStatus: string;
    missingInformation?: string[];
    reason: string;
  }): Promise<HandoffContext> {
    const handoff: HandoffContext = {
      id: crypto.randomUUID(),
      userId: input.userId,
      accountId: input.accountId,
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
    if (this.useDb) {
      await this.dbCreateHandoff(handoff);
    } else {
      this.handoffs.set(handoff.id, handoff);
    }
    if (this.auditLogger) {
      await this.auditLogger.log({
        actor: input.userId,
        accountId: input.accountId,
        resource: `handoff:${handoff.id}`,
        action: "create_handoff",
        result: { ok: true, goal: input.goal },
      });
    }
    return handoff;
  }

  getHandoff(id: string): HandoffContext | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.handoffs.get(id);
  }

  /** Asynchronously get a handoff (works in both modes). */
  async getHandoffAsync(id: string): Promise<HandoffContext | undefined> {
    if (this.useDb) {
      const h = await this.dbGetHandoff(id);
      return h ?? undefined;
    }
    return this.getHandoff(id);
  }

  listHandoffs(userId: UserId, accountId?: AccountId): HandoffContext[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.handoffs.values()).filter((h) => {
      if (h.userId !== userId) return false;
      if (accountId && (!h.accountId || h.accountId !== accountId)) return false;
      return true;
    });
  }

  /** Asynchronously list handoffs (works in both modes). */
  async listHandoffsAsync(userId: UserId, accountId?: AccountId): Promise<HandoffContext[]> {
    if (this.useDb) {
      return this.dbListHandoffs(userId, accountId);
    }
    return Promise.resolve(this.listHandoffs(userId, accountId));
  }

  resolveHandoff(id: string): HandoffContext | undefined {
    if (this.useDb) {
      throw new Error("resolveHandoff not available in DB mode; use resolveHandoffAsync");
    }
    const h = this.handoffs.get(id);
    if (!h) return undefined;
    h.resolved = true;
    this.handoffs.set(id, h);
    return h;
  }

  async resolveHandoffAsync(id: string): Promise<HandoffContext | undefined> {
    if (this.useDb) {
      const h = await this.dbGetHandoff(id);
      if (!h) return undefined;
      const updated: HandoffContext = { ...h, resolved: true };
      await this.dbUpdateHandoff(updated);
      return updated;
    }
    return this.resolveHandoff(id);
  }

  // Create a support ticket through an authorized integration (spec section 17).
  createTicket(input: {
    handoffId: string;
    userId: UserId;
    accountId?: AccountId;
    team: string;
    summary: string;
    priority?: "low" | "medium" | "high" | "urgent";
  }): SupportTicket {
    if (this.useDb) {
      // Synchronous for API compatibility; DB write fire-and-forget.
      const ticket: SupportTicket = {
        id: crypto.randomUUID(),
        handoffId: input.handoffId,
        userId: input.userId,
        accountId: input.accountId,
        team: input.team,
        summary: input.summary,
        priority: input.priority ?? "medium",
        status: "open",
        createdAt: new Date().toISOString(),
      };
      void this.dbCreateTicket(ticket);
      return ticket;
    }
    const handoff = this.handoffs.get(input.handoffId);
    if (!handoff) throw new Error(`Handoff not found: ${input.handoffId}`);
    if (handoff.userId !== input.userId) throw new Error("Handoff user mismatch");
    if (input.accountId && handoff.accountId && handoff.accountId !== input.accountId) {
      throw new Error("Account mismatch for handoff");
    }
    const ticket: SupportTicket = {
      id: crypto.randomUUID(),
      handoffId: input.handoffId,
      userId: input.userId,
      accountId: input.accountId,
      team: input.team,
      summary: input.summary,
      priority: input.priority ?? "medium",
      status: "open",
      createdAt: new Date().toISOString(),
    };
    this.tickets.set(ticket.id, ticket);
    return ticket;
  }

  /** Asynchronously create a support ticket (works in both modes). */
  async createTicketAsync(input: {
    handoffId: string;
    userId: UserId;
    accountId?: AccountId;
    team: string;
    summary: string;
    priority?: "low" | "medium" | "high" | "urgent";
  }): Promise<SupportTicket> {
    const ticket: SupportTicket = {
      id: crypto.randomUUID(),
      handoffId: input.handoffId,
      userId: input.userId,
      accountId: input.accountId,
      team: input.team,
      summary: input.summary,
      priority: input.priority ?? "medium",
      status: "open",
      createdAt: new Date().toISOString(),
    };
    if (this.useDb) {
      const handoff = await this.dbGetHandoff(input.handoffId);
      if (!handoff) throw new Error(`Handoff not found: ${input.handoffId}`);
      if (handoff.userId !== input.userId) throw new Error("Handoff user mismatch");
      if (input.accountId && handoff.accountId && handoff.accountId !== input.accountId) {
        throw new Error("Account mismatch for handoff");
      }
      await this.dbCreateTicket(ticket);
    } else {
      const handoff = this.handoffs.get(input.handoffId);
      if (!handoff) throw new Error(`Handoff not found: ${input.handoffId}`);
      if (handoff.userId !== input.userId) throw new Error("Handoff user mismatch");
      if (input.accountId && handoff.accountId && handoff.accountId !== input.accountId) {
        throw new Error("Account mismatch for handoff");
      }
      this.tickets.set(ticket.id, ticket);
    }
    return ticket;
  }

  listTickets(userId: UserId, accountId?: AccountId): SupportTicket[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.tickets.values()).filter((t) => {
      if (t.userId !== userId) return false;
      if (accountId && (!t.accountId || t.accountId !== accountId)) return false;
      return true;
    });
  }

  /** Asynchronously list tickets (works in both modes). */
  async listTicketsAsync(userId: UserId, accountId?: AccountId): Promise<SupportTicket[]> {
    if (this.useDb) {
      return this.dbListTickets(userId, accountId);
    }
    return Promise.resolve(this.listTickets(userId, accountId));
  }
}

export const defaultHandoff = new HandoffManager();
