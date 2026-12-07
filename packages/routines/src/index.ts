import { z } from "zod";
import type { UserId, AccountId } from "../../schemas/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Pre-authorized routines (spec section 14)
// Each routine lists exact steps, data sources, devices, accounts, recipients,
// time window, spending limit, allowed side effects, confirmation policy,
// expiration/review date, kill switch, audit history, revocation.
// No-confirmation execution only for safe actions or exact configured routine.
// ---------------------------------------------------------------------------

export const RoutineStepSchema = z.object({
  step: z.number().int().positive(),
  action: z.string(),
  tool: z.string().optional(),
  risk: z.string(),
  confirmationRequired: z.boolean().default(true),
});

export const RoutineSchema = z.object({
  id: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  name: z.string(),
  description: z.string().optional(),
  steps: z.array(RoutineStepSchema),
  dataSources: z.array(z.string()).default([]),
  devices: z.array(z.string()).default([]),
  accounts: z.array(z.string()).default([]),
  recipients: z.array(z.string()).default([]),
  timeWindow: z.string().optional(),
  spendingLimit: z.string().optional(),
  allowedSideEffects: z.array(z.string()).default([]),
  confirmationPolicy: z.enum(["always", "never", "routine_only", "consequential"]).default("consequential"),
  expiresAt: z.string().datetime().optional(),
  reviewDate: z.string().datetime().optional(),
  killSwitch: z.boolean().default(true),
  enabled: z.boolean().default(true),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type Routine = z.infer<typeof RoutineSchema>;

export const RoutineExecutionSchema = z.object({
  id: z.string().uuid(),
  routineId: z.string().uuid(),
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
  status: z.enum(["planned", "executing", "succeeded", "failed", "cancelled", "killed", "waiting_for_confirmation"]),
  startedAt: z.string().datetime(),
  completedAt: z.string().datetime().optional(),
  results: z.array(z.unknown()).default([]),
  killSwitchUsed: z.boolean().default(false),
});
export type RoutineExecution = z.infer<typeof RoutineExecutionSchema>;

export const CreateRoutineInputSchema = z.object({
  userId: z.string().uuid(),
  accountId: z.string().uuid().optional(),
  name: z.string(),
  description: z.string().optional(),
  steps: z.array(RoutineStepSchema),
  dataSources: z.array(z.string()).default([]),
  devices: z.array(z.string()).default([]),
  accounts: z.array(z.string()).default([]),
  recipients: z.array(z.string()).default([]),
  timeWindow: z.string().optional(),
  spendingLimit: z.string().optional(),
  allowedSideEffects: z.array(z.string()).default([]),
  confirmationPolicy: z.enum(["always", "never", "routine_only", "consequential"]).default("consequential"),
  expiresAt: z.string().datetime().optional(),
  reviewDate: z.string().datetime().optional(),
  killSwitch: z.boolean().default(true).optional(),
  enabled: z.boolean().default(true).optional(),
});
export type CreateRoutineInput = z.infer<typeof CreateRoutineInputSchema>;

// ---------------------------------------------------------------------------
// Recurring schedule (spec section 14: recurring scheduled tasks)
// ---------------------------------------------------------------------------

export const RoutineScheduleSchema = z.object({
  id: z.string().uuid(),
  routineId: z.string().uuid(),
  cron: z.string(), // standard cron expression
  nextRunAt: z.string().datetime(),
  enabled: z.boolean().default(true),
  createdAt: z.string().datetime(),
});
export type RoutineSchedule = z.infer<typeof RoutineScheduleSchema>;

// ---------------------------------------------------------------------------
// Routine engine with dual-mode persistence (PostgreSQL + in-memory Maps)
// ---------------------------------------------------------------------------

export interface RoutineOptions {
  onKillSwitch?: (routineId: string) => void;
  database?: Database;
}

export class RoutineEngine {
  private routines = new Map<string, Routine>();
  private executions = new Map<string, RoutineExecution[]>();
  private schedules = new Map<string, RoutineSchedule>();
  private spendingTracker = new Map<string, number>(); // routineId -> cumulative spent
  private idempotencyKeys = new Map<string, string>(); // idempotencyKey -> executionId
  private onKillSwitch?: (routineId: string) => void;
  private readonly database: Database | undefined;

  constructor(options: RoutineOptions = {}) {
    this.onKillSwitch = options.onKillSwitch;
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbCreateRoutine(routine: Routine): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO routines (id, user_id, account_id, name, description, steps,
               data_sources, devices, accounts, recipients, time_window,
               spending_limit, allowed_side_effects, confirmation_policy,
               expires_at, review_date, kill_switch, enabled, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
               $15, $16, $17, $18, $19, $20)`,
      [
        routine.id, routine.userId, routine.accountId ?? null, routine.name,
        routine.description ?? null, JSON.stringify(routine.steps ?? []),
        JSON.stringify(routine.dataSources ?? []), JSON.stringify(routine.devices ?? []),
        JSON.stringify(routine.accounts ?? []), JSON.stringify(routine.recipients ?? []),
        routine.timeWindow ?? null, routine.spendingLimit ?? null,
        JSON.stringify(routine.allowedSideEffects ?? []), routine.confirmationPolicy ?? "consequential",
        routine.expiresAt ?? null, routine.reviewDate ?? null, routine.killSwitch,
        routine.enabled, routine.createdAt, routine.updatedAt,
      ],
    );
  }

  private async dbUpdateRoutine(routine: Routine): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE routines SET user_id=$2, account_id=$3, name=$4, description=$5,
               steps=$6, data_sources=$7, devices=$8, accounts=$9,
               recipients=$10, time_window=$11, spending_limit=$12,
               allowed_side_effects=$13, confirmation_policy=$14,
               expires_at=$15, review_date=$16, kill_switch=$17,
               enabled=$18, updated_at=$19
       WHERE id = $1`,
      [
        routine.id, routine.userId, routine.accountId ?? null, routine.name,
        routine.description ?? null, JSON.stringify(routine.steps),
        JSON.stringify(routine.dataSources), JSON.stringify(routine.devices),
        JSON.stringify(routine.accounts), JSON.stringify(routine.recipients),
        routine.timeWindow ?? null, routine.spendingLimit ?? null,
        JSON.stringify(routine.allowedSideEffects), routine.confirmationPolicy,
        routine.expiresAt ?? null, routine.reviewDate ?? null, routine.killSwitch,
        routine.enabled, routine.updatedAt,
      ],
    );
  }

  private async dbDeleteRoutine(id: string): Promise<void> {
    if (!this.database) return;
    await this.database.query("DELETE FROM routines WHERE id = $1", [id]);
  }

  private async dbGetRoutine(id: string): Promise<Routine | null> {
    if (!this.database) return null;
    const rows = await this.database.query<Routine & {
      user_id: string; account_id?: string; steps: unknown;
      data_sources: unknown; devices: unknown; accounts: unknown;
      recipients: unknown; allowed_side_effects: unknown;
      created_at: string; updated_at: string;
    }>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", name, description,
               steps, data_sources AS "dataSources", devices, accounts, recipients,
               time_window AS "timeWindow", spending_limit AS "spendingLimit",
               allowed_side_effects AS "allowedSideEffects",
               confirmation_policy AS "confirmationPolicy", expires_at AS "expiresAt",
               review_date AS "reviewDate", kill_switch AS "killSwitch",
               enabled, created_at AS "createdAt", updated_at AS "updatedAt"
       FROM routines WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      name: r.name,
      description: r.description,
      steps: Array.isArray(r.steps) ? r.steps : [],
      dataSources: Array.isArray(r.dataSources) ? r.dataSources : [],
      devices: Array.isArray(r.devices) ? r.devices : [],
      accounts: Array.isArray(r.accounts) ? r.accounts : [],
      recipients: Array.isArray(r.recipients) ? r.recipients : [],
      timeWindow: r.timeWindow,
      spendingLimit: r.spendingLimit,
      allowedSideEffects: Array.isArray(r.allowedSideEffects) ? r.allowedSideEffects : [],
      confirmationPolicy: r.confirmationPolicy,
      expiresAt: r.expiresAt,
      reviewDate: r.reviewDate,
      killSwitch: r.killSwitch,
      enabled: r.enabled,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    };
  }

  private async dbListRoutines(userId: UserId, accountId?: AccountId): Promise<Routine[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", name, description,
                     steps, data_sources AS "dataSources", devices, accounts, recipients,
                     time_window AS "timeWindow", spending_limit AS "spendingLimit",
                     allowed_side_effects AS "allowedSideEffects",
                     confirmation_policy AS "confirmationPolicy", expires_at AS "expiresAt",
                     review_date AS "reviewDate", kill_switch AS "killSwitch",
                     enabled, created_at AS "createdAt", updated_at AS "updatedAt"
               FROM routines WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<Routine & {
      user_id: string; account_id?: string; steps: unknown;
      data_sources: unknown; devices: unknown; accounts: unknown;
      recipients: unknown; allowed_side_effects: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      userId: r.userId,
      accountId: r.accountId,
      name: r.name,
      description: r.description,
      steps: Array.isArray(r.steps) ? r.steps : [],
      dataSources: Array.isArray(r.dataSources) ? r.dataSources : [],
      devices: Array.isArray(r.devices) ? r.devices : [],
      accounts: Array.isArray(r.accounts) ? r.accounts : [],
      recipients: Array.isArray(r.recipients) ? r.recipients : [],
      timeWindow: r.timeWindow,
      spendingLimit: r.spendingLimit,
      allowedSideEffects: Array.isArray(r.allowedSideEffects) ? r.allowedSideEffects : [],
      confirmationPolicy: r.confirmationPolicy,
      expiresAt: r.expiresAt,
      reviewDate: r.reviewDate,
      killSwitch: r.killSwitch,
      enabled: r.enabled,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    }));
  }

  private async dbCreateExecution(execution: RoutineExecution): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO routine_executions (id, routine_id, user_id, account_id, status,
               started_at, completed_at, results, kill_switch_used)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        execution.id, execution.routineId, execution.userId, execution.accountId ?? null,
        execution.status, execution.startedAt, execution.completedAt ?? null,
        JSON.stringify(execution.results), execution.killSwitchUsed,
      ],
    );
  }

  private async dbListExecutions(routineId: string): Promise<RoutineExecution[]> {
    if (!this.database) return [];
    const rows = await this.database.query<RoutineExecution & {
      routine_id: string; user_id: string; account_id?: string;
      started_at: string; completed_at?: string; results: unknown;
    }>(
      `SELECT id, routine_id AS "routineId", user_id AS "userId",
               account_id AS "accountId", status, started_at AS "startedAt",
               completed_at AS "completedAt", results, kill_switch_used AS "killSwitchUsed"
       FROM routine_executions WHERE routine_id = $1 ORDER BY started_at DESC`,
      [routineId],
    );
    return rows.map((r) => ({
      id: r.id,
      routineId: r.routineId,
      userId: r.userId,
      accountId: r.accountId,
      status: r.status,
      startedAt: r.startedAt,
      completedAt: r.completedAt,
      results: Array.isArray(r.results) ? r.results : [],
      killSwitchUsed: r.killSwitchUsed,
    }));
  }

  private async dbAuditExecutions(userId: UserId): Promise<RoutineExecution[]> {
    if (!this.database) return [];
    const rows = await this.database.query<RoutineExecution & {
      user_id: string; account_id?: string; started_at: string;
      completed_at?: string; results: unknown;
    }>(
      `SELECT id, routine_id AS "routineId", user_id AS "userId",
               account_id AS "accountId", status, started_at AS "startedAt",
               completed_at AS "completedAt", results, kill_switch_used AS "killSwitchUsed"
       FROM routine_executions WHERE user_id = $1 ORDER BY started_at DESC`,
      [userId],
    );
    return rows.map((r) => ({
      id: r.id,
      routineId: r.routineId,
      userId: r.userId,
      accountId: r.accountId,
      status: r.status,
      startedAt: r.startedAt,
      completedAt: r.completedAt,
      results: Array.isArray(r.results) ? r.results : [],
      killSwitchUsed: r.killSwitchUsed,
    }));
  }

  private async dbCreateSchedule(schedule: RoutineSchedule): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO routine_schedules (id, routine_id, cron, next_run_at, enabled, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [schedule.id, schedule.routineId, schedule.cron, schedule.nextRunAt, schedule.enabled, schedule.createdAt],
    );
  }

  private async dbListSchedules(routineId: string): Promise<RoutineSchedule[]> {
    if (!this.database) return [];
    const rows = await this.database.query<RoutineSchedule & {
      routine_id: string; next_run_at: string; created_at: string;
    }>(
      `SELECT id, routine_id AS "routineId", cron, next_run_at AS "nextRunAt", enabled, created_at AS "createdAt"
       FROM routine_schedules WHERE routine_id = $1 ORDER BY next_run_at ASC`,
      [routineId],
    );
    return rows.map((r) => ({
      id: r.id,
      routineId: r.routineId,
      cron: r.cron,
      nextRunAt: r.nextRunAt,
      enabled: r.enabled,
      createdAt: r.createdAt,
    }));
  }

  // ------------------------------------------------------------------
  // Create a routine. Tenant isolation via accountId.
  // ------------------------------------------------------------------

  createRoutine(input: CreateRoutineInput): Routine {
    const now = new Date().toISOString();
    const routine: Routine = {
      id: crypto.randomUUID(),
      ...input,
      accountId: input.accountId,
      killSwitch: input.killSwitch ?? true,
      enabled: input.enabled ?? true,
      createdAt: now,
      updatedAt: now,
    };
    if (this.useDb) {
      throw new Error("createRoutine not available synchronously in DB mode; use createRoutineAsync");
    }
    this.routines.set(routine.id, routine);
    return routine;
  }

  async createRoutineAsync(input: CreateRoutineInput): Promise<Routine> {
    const now = new Date().toISOString();
    const routine: Routine = {
      id: crypto.randomUUID(),
      ...input,
      accountId: input.accountId,
      killSwitch: input.killSwitch ?? true,
      enabled: input.enabled ?? true,
      createdAt: now,
      updatedAt: now,
    };
    if (this.useDb) {
      await this.dbCreateRoutine(routine);
    } else {
      this.routines.set(routine.id, routine);
    }
    return routine;
  }

  getRoutine(id: string): Routine | undefined {
    if (this.useDb) {
      // Synchronous getter not available in DB mode; use getRoutineAsync.
      return undefined;
    }
    return this.routines.get(id);
  }

  /** Asynchronously get a routine (works in both in-memory and DB modes). */
  async getRoutineAsync(id: string): Promise<Routine | undefined> {
    if (this.useDb) {
      const doc = await this.dbGetRoutine(id);
      return doc ?? undefined;
    }
    return this.getRoutine(id);
  }

  /** List routines for a user, optionally filtered by account (tenant isolation). */
  listRoutines(userId: UserId, accountId?: AccountId): Routine[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.routines.values()).filter((r) => {
      if (r.userId !== userId) return false;
      if (accountId) {
        // When filtering by account, only return routines with that exact accountId.
        if (r.accountId !== accountId) return false;
      }
      return true;
    });
  }

  /** Asynchronously list routines (works in both in-memory and DB modes). */
  async listRoutinesAsync(userId: UserId, accountId?: AccountId): Promise<Routine[]> {
    if (this.useDb) {
      return this.dbListRoutines(userId, accountId);
    }
    return Promise.resolve(this.listRoutines(userId, accountId));
  }

  // ------------------------------------------------------------------
  // Enable/disable a routine (revocation control).
  // ------------------------------------------------------------------

  setEnabled(id: string, enabled: boolean, userId?: UserId, accountId?: AccountId): Routine | undefined {
    if (this.useDb) {
      throw new Error("setEnabled not available synchronously in DB mode; use setEnabledAsync");
    }
    const r = this.routines.get(id);
    if (!r) return undefined;
    if (userId && r.userId !== userId) return undefined;
    if (accountId && (!r.accountId || r.accountId !== accountId)) return undefined;
    r.enabled = enabled;
    r.updatedAt = new Date().toISOString();
    this.routines.set(id, r);
    return r;
  }

  async setEnabledAsync(id: string, enabled: boolean, userId?: UserId, accountId?: AccountId): Promise<Routine | undefined> {
    let routine: Routine | undefined;
    if (this.useDb) {
      const existing = await this.dbGetRoutine(id);
      if (!existing) return undefined;
      if (userId && existing.userId !== userId) return undefined;
      if (accountId && (!existing.accountId || existing.accountId !== accountId)) return undefined;
      routine = { ...existing, enabled, updatedAt: new Date().toISOString() };
      await this.dbUpdateRoutine(routine);
    } else {
      routine = this.setEnabled(id, enabled, userId, accountId);
    }
    return routine;
  }

  // ------------------------------------------------------------------
  // Immediate kill switch - stops a routine and marks it killed.
  // Emergency stop: kills a routine and all pending executions.
  // ------------------------------------------------------------------

  killRoutine(id: string, userId?: UserId, accountId?: AccountId): Routine | undefined {
    if (this.useDb) {
      throw new Error("killRoutine not available synchronously in DB mode; use killRoutineAsync");
    }
    const r = this.routines.get(id);
    if (!r) return undefined;
    if (userId && r.userId !== userId) return undefined;
    if (accountId && (!r.accountId || r.accountId !== accountId)) return undefined;
    if (!r.killSwitch) throw new Error(`Routine ${id} has no kill switch`);
    r.enabled = false;
    r.updatedAt = new Date().toISOString();
    this.routines.set(id, r);
    this.onKillSwitch?.(id);
    return r;
  }

  async killRoutineAsync(id: string, userId?: UserId, accountId?: AccountId): Promise<Routine | undefined> {
    let routine: Routine | undefined;
    if (this.useDb) {
      const existing = await this.dbGetRoutine(id);
      if (!existing) return undefined;
      if (userId && existing.userId !== userId) return undefined;
      if (accountId && (!existing.accountId || existing.accountId !== accountId)) return undefined;
      if (!existing.killSwitch) throw new Error(`Routine ${id} has no kill switch`);
      routine = { ...existing, enabled: false, updatedAt: new Date().toISOString() };
      await this.dbUpdateRoutine(routine);
      this.onKillSwitch?.(id);
    } else {
      routine = this.killRoutine(id, userId, accountId);
    }
    return routine;
  }

  // ------------------------------------------------------------------
  // Execute a routine - respects confirmation policy, spending limit,
  // idempotency, and kill switch. No real side effects are performed;
  // steps are simulated and recorded for audit.
  // ------------------------------------------------------------------

  async executeRoutine(routineId: string, actor: string, options: { idempotencyKey?: string; accountId?: AccountId } = {}): Promise<{
    routine: Routine;
    execution: RoutineExecution;
  }> {
    let routine: Routine | undefined;
    if (this.useDb) {
      const doc = await this.dbGetRoutine(routineId);
      routine = doc ?? undefined;
    } else {
      routine = this.routines.get(routineId);
    }
    if (!routine) throw new Error(`Routine not found: ${routineId}`);
    if (!routine.enabled) throw new Error(`Routine ${routineId} is disabled`);
    if (routine.expiresAt && new Date(routine.expiresAt) < new Date()) {
      throw new Error(`Routine ${routineId} has expired`);
    }

    // Idempotency: reject duplicate executions with the same key.
    if (options.idempotencyKey) {
      const existingExecId = this.idempotencyKeys.get(options.idempotencyKey);
      if (existingExecId) {
        throw new Error(`Idempotency key ${options.idempotencyKey} already used for execution ${existingExecId}`);
      }
    }

    // Tenant isolation: actor must own the routine (or match accountId).
    // actor is the userId string in this context.
    if (routine.userId !== actor) {
      throw new Error(`Actor ${actor} is not the owner of routine ${routineId}`);
    }
    if (options.accountId && routine.accountId && routine.accountId !== options.accountId) {
      throw new Error(`Account mismatch for routine ${routineId}`);
    }

    // Spending limit enforcement: block if cumulative spending would exceed the limit.
    if (routine.spendingLimit) {
      const limit = parseSpendingLimit(routine.spendingLimit);
      if (limit !== null) {
        const spent = this.spendingTracker.get(routineId) ?? 0;
        const estimatedCost = routine.steps.length * 1; // $1 per simulated step
        if (spent + estimatedCost > limit) {
          throw new Error(`Routine ${routineId} would exceed spending limit of ${routine.spendingLimit}`);
        }
      }
    }

    const execution: RoutineExecution = {
      id: crypto.randomUUID(),
      routineId,
      userId: routine.userId,
      accountId: routine.accountId,
      status: "executing",
      startedAt: new Date().toISOString(),
      results: [],
      killSwitchUsed: false,
    };

    try {
      for (const step of routine.steps) {
        // Determine whether this step needs confirmation per policy (§14).
        let needsConfirmation = step.confirmationRequired;
        if (routine.confirmationPolicy === "always") needsConfirmation = true;
        if (routine.confirmationPolicy === "never") needsConfirmation = false;
        if (routine.confirmationPolicy === "consequential") {
          needsConfirmation = ["write", "confirm", "draft"].includes(step.risk);
        }

        if (needsConfirmation) {
          execution.results.push({
            step: step.step,
            action: step.action,
            tool: step.tool,
            status: "waiting_for_confirmation",
            executedAt: new Date().toISOString(),
          });
          execution.status = "waiting_for_confirmation";
          execution.completedAt = new Date().toISOString();
          break;
        }
        // Simulated execution: no real side effect until confirmed.
        execution.results.push({
          step: step.step,
          action: step.action,
          tool: step.tool,
          status: "simulated",
          executedAt: new Date().toISOString(),
        });
      }
      if (execution.status === "executing") {
        execution.status = "succeeded";
        execution.completedAt = new Date().toISOString();
      }
    } catch (err: any) {
      execution.status = "failed";
      execution.completedAt = new Date().toISOString();
      execution.results.push({ error: err.message, executedAt: new Date().toISOString() });
    }

    // Record idempotency key and spending.
    if (options.idempotencyKey) {
      this.idempotencyKeys.set(options.idempotencyKey, execution.id);
    }
    if (routine.spendingLimit) {
      const limit = parseSpendingLimit(routine.spendingLimit);
      if (limit !== null) {
        const spent = this.spendingTracker.get(routineId) ?? 0;
        this.spendingTracker.set(routineId, spent + routine.steps.length);
      }
    }

    if (this.useDb) {
      await this.dbCreateExecution(execution);
    } else {
      const list = this.executions.get(routineId) ?? [];
      list.push(execution);
      this.executions.set(routineId, list);
    }
    return { routine, execution };
  }

  listExecutions(routineId: string, userId?: UserId, accountId?: AccountId): RoutineExecution[] {
    if (this.useDb) {
      throw new Error("listExecutions not available synchronously in DB mode; use listExecutionsAsync");
    }
    const all = this.executions.get(routineId) ?? [];
    return all.filter((e) => {
      if (userId && e.userId !== userId) return false;
      if (accountId && (!e.accountId || e.accountId !== accountId)) return false;
      return true;
    });
  }

  async listExecutionsAsync(routineId: string, userId?: UserId, accountId?: AccountId): Promise<RoutineExecution[]> {
    if (this.useDb) {
      return this.dbListExecutions(routineId);
    }
    return Promise.resolve(this.listExecutions(routineId, userId, accountId));
  }

  // Audit: all executions for a user
  auditExecutions(userId: UserId): RoutineExecution[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.executions.values()).flat().filter((e) => e.userId === userId);
  }

  async auditExecutionsAsync(userId: UserId): Promise<RoutineExecution[]> {
    if (this.useDb) {
      return this.dbAuditExecutions(userId);
    }
    return Promise.resolve(this.auditExecutions(userId));
  }

  // ------------------------------------------------------------------
  // Scheduled / recurring tasks (spec section 14)
  // ------------------------------------------------------------------

  createSchedule(routineId: string, cron: string): RoutineSchedule {
    const now = new Date().toISOString();
    const schedule: RoutineSchedule = {
      id: crypto.randomUUID(),
      routineId,
      cron,
      nextRunAt: now,
      enabled: true,
      createdAt: now,
    };
    if (this.useDb) {
      throw new Error("createSchedule not available synchronously in DB mode; use createScheduleAsync");
    }
    this.schedules.set(schedule.id, schedule);
    return schedule;
  }

  async createScheduleAsync(routineId: string, cron: string): Promise<RoutineSchedule> {
    const now = new Date().toISOString();
    const schedule: RoutineSchedule = {
      id: crypto.randomUUID(),
      routineId,
      cron,
      nextRunAt: now,
      enabled: true,
      createdAt: now,
    };
    if (this.useDb) {
      await this.dbCreateSchedule(schedule);
    } else {
      this.schedules.set(schedule.id, schedule);
    }
    return schedule;
  }

  listSchedules(routineId: string): RoutineSchedule[] {
    if (this.useDb) {
      throw new Error("listSchedules not available synchronously in DB mode; use listSchedulesAsync");
    }
    return Array.from(this.schedules.values()).filter((s) => s.routineId === routineId);
  }

  async listSchedulesAsync(routineId: string): Promise<RoutineSchedule[]> {
    if (this.useDb) {
      return this.dbListSchedules(routineId);
    }
    return Promise.resolve(this.listSchedules(routineId));
  }
}

export const defaultRoutines = new RoutineEngine(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ? { database: defaultDatabase } : {},
);

// Parse a spending limit string like "$100", "100 USD", "50.50" into a number.
// Returns null if the limit cannot be parsed (unlimited).
function parseSpendingLimit(limit: string): number | null {
  const match = limit.match(/[\d,]+(?:\.\d+)?/);
  if (!match) return null;
  return parseFloat(match[0].replace(/,/g, ""));
}
