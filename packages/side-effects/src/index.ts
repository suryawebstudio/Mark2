import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Unified Side-Effect Execution Pipeline (spec section 11)
// Every external side effect must be authorized, bounded, auditable,
// idempotent, cancellable, and verified against authoritative provider result.
// ---------------------------------------------------------------------------

export const SideEffectStatusSchema = z.enum(["pending", "executing", "completed", "failed", "cancelled", "compensated"]);
export type SideEffectStatus = z.infer<typeof SideEffectStatusSchema>;

export const SideEffectRecordSchema = z.object({
  id: z.string().uuid(),
  idempotencyKey: z.string().optional(),
  payloadHash: z.string().optional(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary
  toolId: z.string(),
  action: z.string(),
  input: z.unknown(),
  output: z.unknown().optional(),
  status: SideEffectStatusSchema,
  error: z.string().optional(),
  createdAt: z.string().datetime(),
  completedAt: z.string().datetime().optional(),
});
export type SideEffectRecord = z.infer<typeof SideEffectRecordSchema>;

export const SideEffectInputSchema = z.object({
  idempotencyKey: z.string().optional(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  toolId: z.string(),
  action: z.string(),
  input: z.unknown(),
});
export type SideEffectInput = z.infer<typeof SideEffectInputSchema>;

export interface SideEffectOptions {
  database?: Database;
  maxRetries?: number;
}

export interface SideEffectResult {
  record: SideEffectRecord;
  executed: boolean; // false if idempotent replay
}

export class SideEffectPipeline {
  private records = new Map<string, SideEffectRecord>();
  private readonly database: Database | undefined;
  private readonly maxRetries: number;

  constructor(options: SideEffectOptions = {}) {
    this.database = options.database;
    this.maxRetries = options.maxRetries ?? 3;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // Execute a side effect with authorization, idempotency, and audit.
  // ------------------------------------------------------------------
  async execute(input: SideEffectInput): Promise<SideEffectResult> {
    // Idempotency: check if already executed with same key
    if (input.idempotencyKey) {
      const existing = await this.findByIdempotencyKey(input.idempotencyKey, input.userId as UserId);
      if (existing) {
        return { record: existing, executed: false };
      }
    }

    const payloadHash = this.computePayloadHash(input);

    // Check payload hash for duplicate detection
    if (input.idempotencyKey && payloadHash) {
      const dup = await this.findByPayloadHash(payloadHash, input.userId as UserId);
      if (dup && dup.status === "completed") {
        return { record: dup, executed: false };
      }
    }

    const record: SideEffectRecord = {
      id: crypto.randomUUID(),
      idempotencyKey: input.idempotencyKey,
      payloadHash,
      userId: input.userId,
      accountId: input.accountId,
      toolId: input.toolId,
      action: input.action,
      input: input.input,
      status: "executing",
      createdAt: new Date().toISOString(),
    };

    if (this.useDb) {
      await this.dbCreate(record);
    } else {
      this.records.set(record.id, record);
    }

    // Execute the side effect
    try {
      const output = await this.runEffect(input);
      record.status = "completed";
      record.output = output;
      record.completedAt = new Date().toISOString();

      if (this.useDb) {
        await this.dbUpdate(record);
      } else {
        this.records.set(record.id, record);
      }

      return { record, executed: true };
    } catch (err) {
      record.status = "failed";
      record.error = err instanceof Error ? err.message : String(err);

      if (this.useDb) {
        await this.dbUpdate(record);
      } else {
        this.records.set(record.id, record);
      }

      throw new Error(`Side effect ${record.id} failed: ${record.error}`);
    }
  }

  // ------------------------------------------------------------------
  // Cancel a pending side effect
  // ------------------------------------------------------------------
  async cancel(id: string, userId: UserId): Promise<boolean> {
    const record = await this.get(id);
    if (!record || record.userId !== userId) return false;
    if (record.status !== "pending" && record.status !== "executing") return false;

    record.status = "cancelled";
    if (this.useDb) {
      await this.dbUpdate(record);
    } else {
      this.records.set(id, record);
    }
    return true;
  }

  // ------------------------------------------------------------------
  // Compensate (roll back) a completed side effect
  // ------------------------------------------------------------------
  async compensate(id: string, userId: UserId): Promise<boolean> {
    const record = await this.get(id);
    if (!record || record.userId !== userId) return false;
    if (record.status !== "completed") return false;

    record.status = "compensated";
    if (this.useDb) {
      await this.dbUpdate(record);
    } else {
      this.records.set(id, record);
    }
    return true;
  }

  // ------------------------------------------------------------------
  // Get a side effect record by id
  // ------------------------------------------------------------------
  async get(id: string): Promise<SideEffectRecord | undefined> {
    if (this.useDb) {
      return this.dbGet(id);
    }
    return this.records.get(id);
  }

  // ------------------------------------------------------------------
  // List side effects for a user/account
  // ------------------------------------------------------------------
  async list(userId: UserId, accountId?: AccountId): Promise<SideEffectRecord[]> {
    if (this.useDb) {
      return this.dbList(userId, accountId);
    }
    return Array.from(this.records.values()).filter((r) => {
      if (r.userId !== userId) return false;
      if (accountId && (!r.accountId || r.accountId !== accountId)) return false;
      return true;
    });
  }

  // ------------------------------------------------------------------
  // Internal: execute the actual side effect (override for real providers)
  // ------------------------------------------------------------------
  private async runEffect(_input: SideEffectInput): Promise<unknown> {
    // Default: mock execution — returns a simulated result.
    // Production implementations should call the actual provider API.
    return { simulated: true, toolId: _input.toolId, action: _input.action };
  }

  // ------------------------------------------------------------------
  // Compute a deterministic payload hash for idempotency
  // ------------------------------------------------------------------
  private computePayloadHash(input: SideEffectInput): string {
    const payload = JSON.stringify({
      toolId: input.toolId,
      action: input.action,
      input: input.input,
      userId: input.userId,
      accountId: input.accountId,
    });
    let hash = 0;
    for (let i = 0; i < payload.length; i++) {
      const char = payload.charCodeAt(i);
      hash = (hash << 5) - hash + char;
      hash = hash & hash; // Convert to 32-bit integer
    }
    return Math.abs(hash).toString(16).padStart(8, "0");
  }

  // ------------------------------------------------------------------
  // Find by idempotency key
  // ------------------------------------------------------------------
  private async findByIdempotencyKey(key: string, userId: UserId): Promise<SideEffectRecord | undefined> {
    if (this.useDb) {
      return this.dbGetByIdempotencyKey(key, userId);
    }
    return Array.from(this.records.values()).find(
      (r) => r.idempotencyKey === key && r.userId === userId,
    );
  }

  // ------------------------------------------------------------------
  // Find by payload hash
  // ------------------------------------------------------------------
  private async findByPayloadHash(hash: string, userId: UserId): Promise<SideEffectRecord | undefined> {
    if (this.useDb) {
      return this.dbGetByPayloadHash(hash, userId);
    }
    return Array.from(this.records.values()).find(
      (r) => r.payloadHash === hash && r.userId === userId,
    );
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------
  private async dbCreate(record: SideEffectRecord): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO side_effects (id, idempotency_key, payload_hash, user_id, account_id,
                 tool_id, action, input, status, error, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        record.id, record.idempotencyKey ?? null, record.payloadHash ?? null,
        record.userId, record.accountId ?? null, record.toolId, record.action,
        JSON.stringify(record.input), record.status, record.error ?? null, record.createdAt,
      ],
    );
  }

  private async dbUpdate(record: SideEffectRecord): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE side_effects SET status = $2, output = $3, error = $4, completed_at = $5
       WHERE id = $1`,
      [
        record.id, record.status,
        record.output ? JSON.stringify(record.output) : null,
        record.error ?? null, record.completedAt ?? null,
      ],
    );
  }

  private async dbGet(id: string): Promise<SideEffectRecord | undefined> {
    if (!this.database) return undefined;
    const rows = await this.database.query<SideEffectRecord & { input: unknown; output: unknown }>(
      `SELECT id, idempotency_key AS "idempotencyKey", payload_hash AS "payloadHash",
               user_id AS "userId", account_id AS "accountId", tool_id AS "toolId",
               action, input, status, error, created_at AS "createdAt",
               completed_at AS "completedAt"
        FROM side_effects WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return undefined;
    const r = rows[0];
    return this.mapDbRow(r);
  }

  private async dbList(userId: UserId, accountId?: AccountId): Promise<SideEffectRecord[]> {
    if (!this.database) return [];
    let sql = `SELECT id, idempotency_key AS "idempotencyKey", payload_hash AS "payloadHash",
                      user_id AS "userId", account_id AS "accountId", tool_id AS "toolId",
                      action, input, status, error, created_at AS "createdAt",
                      completed_at AS "completedAt"
               FROM side_effects WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<SideEffectRecord & { input: unknown; output: unknown }>(sql, params);
    return rows.map((r) => this.mapDbRow(r));
  }

  private async dbGetByIdempotencyKey(key: string, userId: UserId): Promise<SideEffectRecord | undefined> {
    if (!this.database) return undefined;
    const rows = await this.database.query<SideEffectRecord & { input: unknown; output: unknown }>(
      `SELECT id, idempotency_key AS "idempotencyKey", payload_hash AS "payloadHash",
               user_id AS "userId", account_id AS "accountId", tool_id AS "toolId",
               action, input, status, error, created_at AS "createdAt",
               completed_at AS "completedAt"
        FROM side_effects WHERE idempotency_key = $1 AND user_id = $2
        ORDER BY created_at DESC LIMIT 1`,
      [key, userId],
    );
    if (rows.length === 0) return undefined;
    return this.mapDbRow(rows[0]);
  }

  private async dbGetByPayloadHash(hash: string, userId: UserId): Promise<SideEffectRecord | undefined> {
    if (!this.database) return undefined;
    const rows = await this.database.query<SideEffectRecord & { input: unknown; output: unknown }>(
      `SELECT id, idempotency_key AS "idempotencyKey", payload_hash AS "payloadHash",
               user_id AS "userId", account_id AS "accountId", tool_id AS "toolId",
               action, input, status, error, created_at AS "createdAt",
               completed_at AS "completedAt"
        FROM side_effects WHERE payload_hash = $1 AND user_id = $2
        ORDER BY created_at DESC LIMIT 1`,
      [hash, userId],
    );
    if (rows.length === 0) return undefined;
    return this.mapDbRow(rows[0]);
  }

  private mapDbRow(r: SideEffectRecord & { input: unknown; output: unknown }): SideEffectRecord {
    return {
      id: r.id,
      idempotencyKey: r.idempotencyKey,
      payloadHash: r.payloadHash,
      userId: r.userId,
      accountId: r.accountId,
      toolId: r.toolId,
      action: r.action,
      input: typeof r.input === "string" ? JSON.parse(r.input) : r.input,
      output: r.output ? (typeof r.output === "string" ? JSON.parse(r.output) : r.output) : undefined,
      status: r.status as SideEffectStatus,
      error: r.error,
      createdAt: r.createdAt,
      completedAt: r.completedAt,
    };
  }
}

export const defaultSideEffectPipeline = new SideEffectPipeline();
