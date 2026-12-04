import { randomUUID } from "crypto";
import type {
  Task,
  TaskState,
  PlanStep,
  Message,
  Conversation,
  ConfirmationCard,
} from "../../schemas/src/index.ts";
import { nextState, validateTransition, buildPlan, currentStep, advanceStep } from "../../domain/src/index.ts";
import { defaultRegistry } from "../../tools/src/index.ts";
import { defaultPolicy } from "../../policy/src/index.ts";
import { defaultAuth } from "../../auth/src/index.ts";
import { defaultAudit } from "../../audit/src/index.ts";

export interface InterpretResult {
  goal: string;
  intent: string;
  risk: string;
  tools: string[];
  ambiguity: string[];
  planSteps: Array<{
    action: string;
    tool?: string;
    risk: string;
    expectedResult?: string;
    verification?: string;
  }>;
}

export interface OrchestratorOptions {
  tasks?: Map<string, Task>;
}

export class Orchestrator {
  private tasks: Map<string, Task>;
  private messages = new Map<string, Message[]>();

  constructor(options: OrchestratorOptions = {}) {
    this.tasks = options.tasks ?? new Map();
  }

  // ------------------------------------------------------------------
  // Conversation / task lifecycle
  // ------------------------------------------------------------------

  createConversation(userId: string, deviceId: string, title?: string): Conversation {
    const now = new Date().toISOString();
    const conversation: Conversation = {
      id: randomUUID() as any,
      userId: userId as any,
      deviceId: deviceId as any,
      title,
      createdAt: now,
      updatedAt: now,
    };
    return conversation;
  }

  appendMessage(conversationId: string, role: string, content: string): Message {
    const list = this.messages.get(conversationId) ?? [];
    const message: Message = {
      id: randomUUID() as any,
      conversationId: conversationId as any,
      role: role as any,
      content,
      createdAt: new Date().toISOString(),
    };
    list.push(message);
    this.messages.set(conversationId, list);
    return message;
  }

  getMessages(conversationId: string): Message[] {
    return this.messages.get(conversationId) ?? [];
  }

  // ------------------------------------------------------------------
  // Create a task from an interpreted user request
  // ------------------------------------------------------------------

  createTask(input: {
    userId: string;
    deviceId: string;
    conversationId?: string;
    interpretation: InterpretResult;
  }): { task: Task; confirmationCard?: ConfirmationCard } {
    const now = new Date().toISOString();
    const task: Task = {
      id: randomUUID() as any,
      userId: input.userId as any,
      deviceId: input.deviceId as any,
      conversationId: (input.conversationId ?? undefined) as any,
      goal: input.interpretation.goal,
      state: "planned" as TaskState,
      plan: buildPlan(input.interpretation.planSteps),
      currentStepIndex: 0,
      createdAt: now,
      updatedAt: now,
    };

    const needsConfirmation = ["write", "confirm", "draft"].includes(input.interpretation.risk);

    let confirmationCard: ConfirmationCard | undefined;
    if (needsConfirmation) {
      task.state = "waiting_for_confirmation" as TaskState;
      confirmationCard = {
        actionId: randomUUID() as any,
        action: input.interpretation.goal,
        consequence: input.interpretation.intent,
        risk: input.interpretation.risk as any,
        expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      };
      task.pendingConfirmation = confirmationCard;
    }

    this.tasks.set(task.id, task);
    defaultAudit.log({
      actor: input.userId,
      accountId: input.userId as any,
      resource: `task:${task.id}`,
      action: "create_task",
      tool: undefined,
      result: { state: task.state, goal: task.goal },
    });
    return { task, confirmationCard };
  }

  getTask(taskId: string): Task | undefined {
    return this.tasks.get(taskId);
  }

  // ------------------------------------------------------------------
  // Policy evaluation before executing a step
  // ------------------------------------------------------------------

  async evaluateStep(taskId: string, actor: string, toolId: string, input: unknown, risk: string, platform: string) {
    const task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    const decision = await defaultPolicy.evaluate({
      actor,
      accountId: task.userId as any,
      toolId,
      input,
      risk: risk as any,
      platform: platform as any,
    });
    return { task, decision };
  }

  // ------------------------------------------------------------------
  // Execute the current plan step
  // ------------------------------------------------------------------

  async executeStep(taskId: string, actor: string, platform: string): Promise<{
    task: Task;
    step: PlanStep | undefined;
    result: unknown;
  }> {
    let task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);

    const transition = validateTransition(task.state, "executing");
    if (!transition.ok) {
      throw new Error(`Cannot execute task in state ${task.state}: ${transition.reason}`);
    }

    const step = currentStep(task);
    if (!step) {
      task.state = "succeeded" as TaskState;
      this.tasks.set(taskId, task);
      return { task, step: undefined, result: null };
    }

    if (step.tool) {
      const tool = defaultRegistry.get(step.tool);
      if (!tool) throw new Error(`Tool not found: ${step.tool}`);
      const { decision } = await this.evaluateStep(taskId, actor, step.tool, {}, step.risk, platform);
      if (decision.decision === "deny") {
        task.state = "rejected" as TaskState;
        this.tasks.set(taskId, task);
        return { task, step, result: { error: "denied by policy", reasons: decision.reasons } };
      }
      if (decision.requiredConfirmation && task.state !== "waiting_for_confirmation") {
        task.state = "waiting_for_confirmation" as TaskState;
        this.tasks.set(taskId, task);
        return { task, step, result: { error: "confirmation required", card: task.pendingConfirmation } };
      }

      let result: unknown;
      try {
        result = await defaultRegistry.execute(step.tool, {});
        task = advanceStep(task);
        task.state = step.status === "failed" ? ("failed" as TaskState) : task.state;
        this.tasks.set(taskId, task);
        defaultAudit.log({
          actor,
          accountId: task.userId as any,
          resource: `task:${taskId}`,
          action: "execute_step",
          tool: step.tool,
          result,
        });
        return { task, step, result };
      } catch (err) {
        task.state = "failed" as TaskState;
        task.error = err instanceof Error ? err.message : String(err);
        this.tasks.set(taskId, task);
        return { task, step, result: { error: task.error } };
      }
    }

    // Non-tool step: mark succeeded and advance.
    task = advanceStep(task);
    this.tasks.set(taskId, task);
    return { task, step, result: null };
  }

  // ------------------------------------------------------------------
  // Confirm / cancel a pending task
  // ------------------------------------------------------------------

  confirmTask(taskId: string, actor: string): { task: Task; confirmed: boolean } {
    const task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    if (task.state !== "waiting_for_confirmation") {
      return { task, confirmed: false };
    }
    const transition = validateTransition(task.state, "executing");
    if (!transition.ok) throw new Error(transition.reason!);
    task.state = "executing" as TaskState;
    task.pendingConfirmation = undefined;
    this.tasks.set(taskId, task);
    defaultAudit.log({
      actor,
      accountId: task.userId as any,
      resource: `task:${taskId}`,
      action: "confirm_task",
      result: { state: task.state },
    });
    return { task, confirmed: true };
  }

  cancelTask(taskId: string, actor: string): Task {
    let task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    const transition = validateTransition(task.state, "cancelled");
    if (!transition.ok) throw new Error(transition.reason!);
    task.state = "cancelled" as TaskState;
    this.tasks.set(taskId, task);
    defaultAudit.log({
      actor,
      accountId: task.userId as any,
      resource: `task:${taskId}`,
      action: "cancel_task",
      result: { state: task.state },
    });
    return task;
  }

  listTasks(userId?: string): Task[] {
    const all = Array.from(this.tasks.values());
    return userId ? all.filter((t) => t.userId === userId) : all;
  }
}

export const defaultOrchestrator = new Orchestrator();
