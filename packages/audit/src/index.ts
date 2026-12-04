import { randomUUID } from "crypto";
import type { AuditEvent, UserId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// Fields that must never be written to the audit log (spec section 15).
const REDACT_KEYS = /password|token|otp|secret|pin|credential|api_key|apikey/i;

/** Privacy-minimizing redaction of arbitrary objects. */
export function redact(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return REDACT_KEYS.test(value) ? "[REDACTED]" : value;
  }
  if (Array.isArray(value)) return value.map(redact);
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = REDACT_KEYS.test(k) ? "[REDACTED]" : redact(v);
    }
    return out;
  }
  return value;
}

export interface AuditLoggerOptions {
  maxEvents?: number;
  database?: Database;
}

// ---------------------------------------------------------------------------
// AuditLogger — append-only audit event log.
// Dual-mode: PostgreSQL when a Database is provided, in-memory array otherwise.
// Phase 2: production persists audit events to PostgreSQL (immutable append-only).
// ---------------------------------------------------------------------------

export class AuditLogger {
  private events: AuditEvent[] = [];
  private readonly maxEvents: number;
  private readonly database: Database | undefined;

  constructor(options: AuditLoggerOptions = {}) {
    this.maxEvents = options.maxEvents ?? 10000;
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  /** Persist a single audit event to PostgreSQL. */
  private async dbLog(event: AuditEvent): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO audit_events (id, actor, account_id, resource, action, when, policy, tool, result)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        event.id,
        event.actor,
        event.accountId ?? null,
        event.resource,
        event.action,
        event.when,
        event.policy ?? null,
        event.tool ?? null,
        event.result ? JSON.stringify(event.result) : null,
      ],
    );
  }

  /** Load audit events from PostgreSQL with optional filters. */
  private async dbList(filter?: {
    actor?: string;
    accountId?: UserId;
    resource?: string;
    action?: string;
  }): Promise<AuditEvent[]> {
    if (!this.database) return [];
    let sql = `SELECT id, actor, account_id AS "accountId", resource, action, when, policy, tool, result
               FROM audit_events`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    let paramIdx = 1;

    if (filter?.actor) {
      conditions.push(`actor = $${paramIdx++}`);
      params.push(filter.actor);
    }
    if (filter?.accountId) {
      conditions.push(`account_id = $${paramIdx++}`);
      params.push(filter.accountId);
    }
    if (filter?.resource) {
      conditions.push(`resource = $${paramIdx++}`);
      params.push(filter.resource);
    }
    if (filter?.action) {
      conditions.push(`action = $${paramIdx++}`);
      params.push(filter.action);
    }
    if (conditions.length > 0) {
      sql += ` WHERE ${conditions.join(" AND ")}`;
    }
    sql += ` ORDER BY when DESC`;

    const rows = await this.database.query<AuditEvent & {
      account_id?: string;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      actor: r.actor,
      accountId: r.accountId,
      resource: r.resource,
      action: r.action,
      when: r.when,
      policy: r.policy,
      tool: r.tool,
      result: r.result ? (typeof r.result === "string" ? JSON.parse(r.result) : r.result) : undefined,
    }));
  }

  /** Get a single audit event by id from PostgreSQL. */
  private async dbGet(id: string): Promise<AuditEvent | undefined> {
    if (!this.database) return undefined;
    const rows = await this.database.query<AuditEvent & { account_id?: string }>(
      `SELECT id, actor, account_id AS "accountId", resource, action, when, policy, tool, result
       FROM audit_events WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return undefined;
    const r = rows[0];
    return {
      id: r.id,
      actor: r.actor,
      accountId: r.accountId,
      resource: r.resource,
      action: r.action,
      when: r.when,
      policy: r.policy,
      tool: r.tool,
      result: r.result ? (typeof r.result === "string" ? JSON.parse(r.result) : r.result) : undefined,
    };
  }

  /** Count audit events in PostgreSQL. */
  private async dbCount(): Promise<number> {
    if (!this.database) return 0;
    const rows = await this.database.query<{ count: string }>(
      "SELECT COUNT(*) AS count FROM audit_events",
    );
    return parseInt(rows[0]?.count ?? "0", 10);
  }

  log(event: Omit<AuditEvent, "id" | "when">): AuditEvent {
    const auditEvent: AuditEvent = {
      id: randomUUID(),
      when: new Date().toISOString(),
      ...event,
      result: event.result ? redact(event.result) : undefined,
    };

    // In-memory buffer (always kept, even in DB mode, for immediate reads).
    this.events.unshift(auditEvent);
    if (this.events.length > this.maxEvents) this.events.pop();

    // Persist to PostgreSQL (fire-and-forget; failures are logged, not thrown).
    if (this.useDb) {
      this.dbLog(auditEvent).catch((err) => {
        console.error("[audit] failed to persist event:", err.message);
      });
    }

    return auditEvent;
  }

  list(filter?: {
    actor?: string;
    accountId?: UserId;
    resource?: string;
    action?: string;
  }): AuditEvent[] {
    // Prefer in-memory buffer for immediate consistency; DB is the source of truth on restart.
    let result = [...this.events];
    if (filter?.actor) result = result.filter((e) => e.actor === filter.actor);
    if (filter?.accountId) result = result.filter((e) => e.accountId === filter.accountId);
    if (filter?.resource) result = result.filter((e) => e.resource === filter.resource);
    if (filter?.action) result = result.filter((e) => e.action === filter.action);
    return result;
  }

  /** Asynchronously list from PostgreSQL (source of truth). */
  async listFromDb(filter?: {
    actor?: string;
    accountId?: UserId;
    resource?: string;
    action?: string;
  }): Promise<AuditEvent[]> {
    if (this.useDb) return this.dbList(filter);
    return this.list(filter);
  }

  get(id: string): AuditEvent | undefined {
    return this.events.find((e) => e.id === id);
  }

  /** Asynchronously get from PostgreSQL. */
  async getFromDb(id: string): Promise<AuditEvent | undefined> {
    if (this.useDb) return this.dbGet(id);
    return this.get(id);
  }

  count(): number {
    return this.events.length;
  }

  /** Asynchronously count from PostgreSQL. */
  async countFromDb(): Promise<number> {
    if (this.useDb) return this.dbCount();
    return this.count();
  }
}

export const defaultAudit = new AuditLogger();
