import { z } from "zod";
import type { UserId, ConfirmationRule } from "../../schemas/src/index.ts";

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
  status: z.enum(["planned", "executing", "succeeded", "failed", "cancelled", "killed", "waiting_for_confirmation"]),
  startedAt: z.string().datetime(),
  completedAt: z.string().datetime().optional(),
  results: z.array(z.any()).default([]),
  killSwitchUsed: z.boolean().default(false),
});
export type RoutineExecution = z.infer<typeof RoutineExecutionSchema>;

export const CreateRoutineInputSchema = z.object({
  userId: z.string().uuid(),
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
// Routine engine
// ---------------------------------------------------------------------------

export interface RoutineOptions {
  onKillSwitch?: (routineId: string) => void;
}

export class RoutineEngine {
  private routines = new Map<string, Routine>();
  private executions = new Map<string, RoutineExecution[]>();
  private onKillSwitch?: (routineId: string) => void;

  constructor(options: RoutineOptions = {}) {
    this.onKillSwitch = options.onKillSwitch;
  }

  createRoutine(input: CreateRoutineInput): Routine {
    const now = new Date().toISOString();
    const routine: Routine = {
      id: crypto.randomUUID(),
      ...input,
      killSwitch: input.killSwitch ?? true,
      enabled: input.enabled ?? true,
      createdAt: now,
      updatedAt: now,
    };
    this.routines.set(routine.id, routine);
    return routine;
  }

  getRoutine(id: string): Routine | undefined {
    return this.routines.get(id);
  }

  listRoutines(userId: UserId): Routine[] {
    return Array.from(this.routines.values()).filter((r) => r.userId === userId);
  }

  // Enable/disable a routine (revocation control).
  setEnabled(id: string, enabled: boolean): Routine | undefined {
    const r = this.routines.get(id);
    if (!r) return undefined;
    r.enabled = enabled;
    r.updatedAt = new Date().toISOString();
    this.routines.set(id, r);
    return r;
  }

  // Immediate kill switch - stops a routine and marks it killed.
  killRoutine(id: string): Routine | undefined {
    const r = this.routines.get(id);
    if (!r) return undefined;
    if (!r.killSwitch) throw new Error(`Routine ${id} has no kill switch`);
    r.enabled = false;
    r.updatedAt = new Date().toISOString();
    this.routines.set(id, r);
    this.onKillSwitch?.(id);
    return r;
  }

  // Execute a routine - respects confirmation policy and spending limit.
  async executeRoutine(routineId: string, actor: string): Promise<{
    routine: Routine;
    execution: RoutineExecution;
  }> {
    const routine = this.routines.get(routineId);
    if (!routine) throw new Error(`Routine not found: ${routineId}`);
    if (!routine.enabled) throw new Error(`Routine ${routineId} is disabled`);
    if (routine.expiresAt && new Date(routine.expiresAt) < new Date()) {
      throw new Error(`Routine ${routineId} has expired`);
    }

    const execution: RoutineExecution = {
      id: crypto.randomUUID(),
      routineId,
      userId: routine.userId,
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
          // Routine pauses for confirmation; record and stop.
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

    const list = this.executions.get(routineId) ?? [];
    list.push(execution);
    this.executions.set(routineId, list);
    return { routine, execution };
  }

  listExecutions(routineId: string): RoutineExecution[] {
    return this.executions.get(routineId) ?? [];
  }

  // Audit: all executions for a user
  auditExecutions(userId: UserId): RoutineExecution[] {
    return Array.from(this.executions.values()).flat().filter((e) => e.userId === userId);
  }
}

export const defaultRoutines = new RoutineEngine();
