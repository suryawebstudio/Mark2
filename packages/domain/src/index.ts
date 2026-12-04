import type {
  Task,
  TaskState,
  PlanStep,
  Tool,
  Memory,
  Integration,
  Device,
  ConfirmationRule,
} from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Task state machine (spec section 16: action states)
// ---------------------------------------------------------------------------

export type TaskStateMachineEvent =
  | { type: "PLAN" }
  | { type: "REQUEST_PERMISSION" }
  | { type: "REQUEST_CONFIRMATION" }
  | { type: "START_EXECUTION" }
  | { type: "STEP_SUCCESS" }
  | { type: "STEP_FAILURE"; error: string }
  | { type: "TASK_SUCCESS" }
  | { type: "TASK_FAILURE"; error: string }
  | { type: "TIMEOUT" }
  | { type: "CANCEL" }
  | { type: "REJECT" }
  | { type: "NEEDS_HUMAN_REVIEW" }
  | { type: "AMBIGUOUS" };

// Allowed transitions per spec section 16.
const TRANSITIONS: Record<TaskState, TaskState[]> = {
  planned: ["waiting_for_permission", "waiting_for_confirmation", "executing", "cancelled", "ambiguous"],
  waiting_for_permission: ["planned", "executing", "cancelled", "rejected"],
  waiting_for_confirmation: ["executing", "cancelled", "rejected"],
  executing: ["succeeded", "failed", "timed_out", "cancelled", "needs_human_review"],
  succeeded: [], // terminal
  pending: ["succeeded", "failed", "timed_out", "cancelled"],
  rejected: ["planned"], // may be re-planned
  failed: ["planned", "cancelled"],
  timed_out: ["planned", "cancelled"],
  not_found: [],
  ambiguous: ["planned", "cancelled"],
  cancelled: [], // terminal
  needs_human_review: ["planned", "cancelled"],
};

export function canTransition(from: TaskState, to: TaskState): boolean {
  return TRANSITIONS[from]?.includes(to) ?? false;
}

/** Apply an event to a task and return the next state (or throw on invalid transition). */
export function nextState(current: TaskState, event: TaskStateMachineEvent): TaskState {
  switch (event.type) {
    case "PLAN":
      return current === "planned" ? current : "planned";
    case "REQUEST_PERMISSION":
      return "waiting_for_permission";
    case "REQUEST_CONFIRMATION":
      return "waiting_for_confirmation";
    case "START_EXECUTION":
      return "executing";
    case "STEP_SUCCESS":
      return current;
    case "STEP_FAILURE":
      return "failed";
    case "TASK_SUCCESS":
      return "succeeded";
    case "TASK_FAILURE":
      return "failed";
    case "TIMEOUT":
      return "timed_out";
    case "CANCEL":
      return "cancelled";
    case "REJECT":
      return "rejected";
    case "NEEDS_HUMAN_REVIEW":
      return "needs_human_review";
    case "AMBIGUOUS":
      return "ambiguous";
  }
}

/** Validate a full transition (current -> target) is permitted by the state machine. */
export function validateTransition(from: TaskState, to: TaskState): { ok: boolean; reason?: string } {
  if (from === to) return { ok: true };
  if (!canTransition(from, to)) {
    return { ok: false, reason: `Invalid transition ${from} -> ${to}` };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Plan helpers
// ---------------------------------------------------------------------------

export function buildPlan(steps: Array<{
  action: string;
  tool?: string;
  risk: string;
  expectedResult?: string;
  verification?: string;
}>): PlanStep[] {
  return steps.map((s, i) => ({
    step: i + 1,
    action: s.action,
    tool: s.tool,
    risk: s.risk as any,
    expectedResult: s.expectedResult,
    verification: s.verification,
    status: "planned",
  }));
}

export function currentStep(task: Task): PlanStep | undefined {
  const idx = task.currentStepIndex ?? 0;
  return (task.plan ?? [])[idx];
}

export function advanceStep(task: Task): Task {
  const idx = (task.currentStepIndex ?? 0) + 1;
  const plan = (task.plan ?? []).map((s, i) =>
    i < idx ? { ...s, status: "succeeded" as const } : s
  );
  return { ...task, plan, currentStepIndex: idx, updatedAt: new Date().toISOString() };
}

// ---------------------------------------------------------------------------
// Domain value objects
// ---------------------------------------------------------------------------

export interface DomainTool extends Tool {
  execute: (input: unknown) => Promise<unknown>;
}

export interface MemoryStore {
  get(userId: string, category?: string): Promise<Memory[]>;
  put(memory: Memory): Promise<void>;
  remove(id: string): Promise<void>;
}

export interface IntegrationClient {
  id: string;
  provider: string;
  scopes: string[];
  isConnected(): boolean;
}

export interface DeviceCapability {
  deviceId: string;
  platform: string;
  capabilities: string[];
}
