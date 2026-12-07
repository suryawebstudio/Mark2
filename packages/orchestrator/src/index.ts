import { randomUUID } from "crypto";
import type {
  Task,
  TaskState,
  PlanStep,
  Message,
  Conversation,
  ConfirmationCard,
  UserId,
  AccountId,
  DeviceId,
  ConversationId,
  TaskId,
  ToolRisk,
  Platform,
} from "../../schemas/src/index.ts";
import {
  parseId,
  parseUserId,
  parseDeviceId,
  parseConversationId,
  parseTaskId,
  parseActionId,
} from "../../schemas/src/index.ts";
import {
  validateTransition, buildPlan, currentStep, advanceStep,
} from "../../domain/src/index.ts";
import { defaultRegistry } from "../../tools/src/index.ts";
import { defaultPolicy } from "../../policy/src/index.ts";
import { defaultAudit } from "../../audit/src/index.ts";
import { defaultDatabase } from "../../database/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import type { AuditLogger } from "../../audit/src/index.ts";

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
  database?: Database;
  auditLogger?: AuditLogger;
}

export class Orchestrator {
  private tasks = new Map<string, Task>();
  private conversations = new Map<string, Conversation>();
  private messages = new Map<string, Message[]>();
  private readonly database: Database | undefined;
  private readonly auditLogger: AuditLogger | undefined;

  constructor(options: OrchestratorOptions = {}) {
    this.tasks = options.tasks ?? new Map();
    this.database = options.database;
    this.auditLogger = options.auditLogger;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbCreateConversation(conversation: Conversation): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO conversations (id, user_id, account_id, device_id, title, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        conversation.id, conversation.userId, conversation.accountId ?? null,
        conversation.deviceId, conversation.title ?? null,
        conversation.createdAt, conversation.updatedAt,
      ],
    );
  }

  private async dbGetConversation(id: string): Promise<Conversation | null> {
    if (!this.database) return null;
    type ConvRow = {
      id: string; userId: string; accountId?: string; deviceId: string;
      title?: string; createdAt: string; updatedAt: string;
    };
    const rows = await this.database.query<ConvRow>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
               title, created_at AS "createdAt", updated_at AS "updatedAt"
       FROM conversations WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      id: r.id as ConversationId,
      userId: r.userId as UserId,
      accountId: r.accountId as AccountId | undefined,
      deviceId: r.deviceId as DeviceId,
      title: r.title,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    };
  }

  private async dbListConversations(userId: UserId, accountId?: AccountId): Promise<Conversation[]> {
    if (!this.database) return [];
    type ConvRow = {
      id: string; userId: string; accountId?: string; deviceId: string;
      title?: string; createdAt: string; updatedAt: string;
    };
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
                     title, created_at AS "createdAt", updated_at AS "updatedAt"
               FROM conversations WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<ConvRow>(sql, params);
    return rows.map((r) => ({
      id: r.id as ConversationId,
      userId: r.userId as UserId,
      accountId: r.accountId as AccountId | undefined,
      deviceId: r.deviceId as DeviceId,
      title: r.title,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    }));
  }

  private async dbCreateMessage(message: Message): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO messages (id, conversation_id, role, content, tool_calls, tool_result, sources, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        message.id, message.conversationId, message.role, message.content,
        message.toolCalls ? JSON.stringify(message.toolCalls) : null,
        message.toolResult ? JSON.stringify(message.toolResult) : null,
        message.sources ? JSON.stringify(message.sources) : null,
        message.createdAt,
      ],
    );
  }

  private async dbListMessages(conversationId: string): Promise<Message[]> {
    if (!this.database) return [];
    type MsgRow = {
      id: string; conversationId: string; role: string; content: string;
      toolCalls?: string; toolResult?: string; sources?: string; createdAt: string;
    };
    const rows = await this.database.query<MsgRow>(
      `SELECT id, conversation_id AS "conversationId", role, content,
               tool_calls AS "toolCalls", tool_result AS "toolResult",
               sources AS "sources", created_at AS "createdAt"
       FROM messages WHERE conversation_id = $1 ORDER BY created_at ASC`,
      [conversationId],
    );
    return rows.map((r) => ({
      id: r.id as Message["id"],
      conversationId: r.conversationId as ConversationId,
      role: r.role as Message["role"],
      content: r.content,
      toolCalls: r.toolCalls ? JSON.parse(r.toolCalls) : undefined,
      toolResult: r.toolResult ? JSON.parse(r.toolResult) : undefined,
      sources: r.sources ? JSON.parse(r.sources) : undefined,
      createdAt: r.createdAt,
    }));
  }

  private async dbCreateTask(task: Task): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO tasks (id, user_id, account_id, device_id, conversation_id, goal, state,
               plan, current_step_index, pending_confirmation, error, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
      [
        task.id, task.userId, task.accountId ?? null, task.deviceId,
        task.conversationId ?? null, task.goal, task.state,
        task.plan ? JSON.stringify(task.plan) : null,
        task.currentStepIndex ?? null,
        task.pendingConfirmation ? JSON.stringify(task.pendingConfirmation) : null,
        task.error ?? null, task.createdAt, task.updatedAt,
      ],
    );
  }

  private async dbUpdateTask(task: Task): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `UPDATE tasks SET user_id=$2, account_id=$3, device_id=$4, conversation_id=$5,
               goal=$6, state=$7, plan=$8, current_step_index=$9,
               pending_confirmation=$10, error=$11, updated_at=$12
       WHERE id = $1`,
      [
        task.id, task.userId, task.accountId ?? null, task.deviceId,
        task.conversationId ?? null, task.goal, task.state,
        task.plan ? JSON.stringify(task.plan) : null,
        task.currentStepIndex ?? null,
        task.pendingConfirmation ? JSON.stringify(task.pendingConfirmation) : null,
        task.error ?? null, task.updatedAt,
      ],
    );
  }

  private async dbGetTask(id: string): Promise<Task | null> {
    if (!this.database) return null;
    type TaskRow = {
      id: string; userId: string; accountId?: string; deviceId: string;
      conversationId?: string; goal: string; state: string; plan?: unknown;
      currentStepIndex?: number; pendingConfirmation?: unknown; error?: string;
      createdAt: string; updatedAt: string;
    };
    const rows = await this.database.query<TaskRow>(
      `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
               conversation_id AS "conversationId", goal, state, plan,
               current_step_index AS "currentStepIndex",
               pending_confirmation AS "pendingConfirmation", error,
               created_at AS "createdAt", updated_at AS "updatedAt"
       FROM tasks WHERE id = $1`,
      [id],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      id: r.id as TaskId,
      userId: r.userId as UserId,
      accountId: r.accountId as AccountId | undefined,
      deviceId: r.deviceId as DeviceId,
      conversationId: r.conversationId as ConversationId | undefined,
      goal: r.goal,
      state: r.state as TaskState,
      plan: typeof r.plan === "string" ? JSON.parse(r.plan) : r.plan,
      currentStepIndex: r.currentStepIndex,
      pendingConfirmation: typeof r.pendingConfirmation === "string" ? JSON.parse(r.pendingConfirmation) : r.pendingConfirmation,
      error: r.error,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    };
  }

  private async dbListTasks(userId?: UserId, accountId?: AccountId): Promise<Task[]> {
    if (!this.database) return [];
    type TaskRow = {
      id: string; userId: string; accountId?: string; deviceId: string;
      conversationId?: string; goal: string; state: string; plan?: unknown;
      currentStepIndex?: number; pendingConfirmation?: unknown; error?: string;
      createdAt: string; updatedAt: string;
    };
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", device_id AS "deviceId",
                     conversation_id AS "conversationId", goal, state, plan,
                     current_step_index AS "currentStepIndex",
                     pending_confirmation AS "pendingConfirmation", error,
                     created_at AS "createdAt", updated_at AS "updatedAt"
               FROM tasks`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (userId) {
      conditions.push(`user_id = $${params.length + 1}`);
      params.push(userId);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY created_at DESC`;
    const rows = await this.database.query<TaskRow>(sql, params);
    return rows.map((r) => ({
      id: r.id as TaskId,
      userId: r.userId as UserId,
      accountId: r.accountId as AccountId | undefined,
      deviceId: r.deviceId as DeviceId,
      conversationId: r.conversationId as ConversationId | undefined,
      goal: r.goal,
      state: r.state as TaskState,
      plan: typeof r.plan === "string" ? JSON.parse(r.plan) : r.plan,
      currentStepIndex: r.currentStepIndex,
      pendingConfirmation: typeof r.pendingConfirmation === "string" ? JSON.parse(r.pendingConfirmation) : r.pendingConfirmation,
      error: r.error,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    }));
  }

  // ------------------------------------------------------------------
  // Conversation / task lifecycle
  // ------------------------------------------------------------------

  createConversation(userId: string, deviceId: string, title?: string, accountId?: AccountId): Conversation {
    const now = new Date().toISOString();
    const conversation: Conversation = {
      id: parseConversationId(randomUUID()),
      userId: parseUserId(userId),
      accountId,
      deviceId: parseDeviceId(deviceId),
      title,
      createdAt: now,
      updatedAt: now,
    };
    if (this.useDb) {
      throw new Error("createConversation not available synchronously in DB mode; use createConversationAsync");
    }
    this.conversations.set(conversation.id, conversation);
    return conversation;
  }

  async createConversationAsync(userId: string, deviceId: string, title?: string, accountId?: AccountId): Promise<Conversation> {
    const now = new Date().toISOString();
    const conversation: Conversation = {
      id: parseConversationId(randomUUID()),
      userId: parseUserId(userId),
      accountId,
      deviceId: parseDeviceId(deviceId),
      title,
      createdAt: now,
      updatedAt: now,
    };
    if (this.useDb) {
      await this.dbCreateConversation(conversation);
    } else {
      this.conversations.set(conversation.id, conversation);
    }
    return conversation;
  }

  async getConversationAsync(id: string): Promise<Conversation | undefined> {
    if (this.useDb) {
      const conversation = await this.dbGetConversation(id);
      return conversation ?? undefined;
    }
    return this.conversations.get(id);
  }

  appendMessage(conversationId: string, role: string, content: string): Message {
    const list = this.messages.get(conversationId) ?? [];
    const message: Message = {
      id: parseId(randomUUID()),
      conversationId: parseConversationId(conversationId),
      role: role as Message["role"],
      content,
      createdAt: new Date().toISOString(),
    };
    list.push(message);
    this.messages.set(conversationId, list);
    if (this.useDb) {
      throw new Error("appendMessage not available synchronously in DB mode; use appendMessageAsync");
    }
    return message;
  }

  async appendMessageAsync(conversationId: string, role: string, content: string): Promise<Message> {
    const list = this.messages.get(conversationId) ?? [];
    const message: Message = {
      id: parseId(randomUUID()),
      conversationId: parseConversationId(conversationId),
      role: role as Message["role"],
      content,
      createdAt: new Date().toISOString(),
    };
    list.push(message);
    this.messages.set(conversationId, list);
    if (this.useDb) {
      await this.dbCreateMessage(message);
    }
    return message;
  }

  getMessages(conversationId: string): Message[] {
    if (this.useDb) {
      throw new Error("getMessages not available synchronously in DB mode; use getMessagesAsync");
    }
    return this.messages.get(conversationId) ?? [];
  }

  async getMessagesAsync(conversationId: string): Promise<Message[]> {
    if (this.useDb) {
      return this.dbListMessages(conversationId);
    }
    return Promise.resolve(this.getMessages(conversationId));
  }

  // ------------------------------------------------------------------
  // Create a task from an interpreted user request
  // ------------------------------------------------------------------

  createTask(input: {
    userId: string;
    deviceId: string;
    conversationId?: string;
    accountId?: AccountId;
    interpretation: InterpretResult;
  }): { task: Task; confirmationCard?: ConfirmationCard } {
    const now = new Date().toISOString();
    const task: Task = {
      id: parseTaskId(randomUUID()),
      userId: parseUserId(input.userId),
      accountId: input.accountId,
      deviceId: parseDeviceId(input.deviceId),
      conversationId: (input.conversationId ?? undefined) as ConversationId | undefined,
      goal: input.interpretation.goal,
      state: "planned" as TaskState,
      plan: buildPlan(input.interpretation.planSteps),
      currentStepIndex: 0,
      createdAt: now,
      updatedAt: now,
    };

    const needsConfirmation = ["write", "confirm", "draft"].includes(input.interpretation.risk as ToolRisk);

    let confirmationCard: ConfirmationCard | undefined;
    if (needsConfirmation) {
      task.state = "waiting_for_confirmation" as TaskState;
      confirmationCard = {
        actionId: parseActionId(randomUUID()),
        action: input.interpretation.goal,
        consequence: input.interpretation.intent,
        risk: input.interpretation.risk as ToolRisk,
        expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      };
      task.pendingConfirmation = confirmationCard;
    }

    if (this.useDb) {
      throw new Error("createTask not available synchronously in DB mode; use createTaskAsync");
    }
    this.tasks.set(task.id, task);

    const auditLogger = this.auditLogger ?? defaultAudit;
    void auditLogger.log({
      actor: input.userId,
      accountId: input.accountId,
      resource: `task:${task.id}`,
      action: "create_task",
      tool: undefined,
      result: { state: task.state, goal: task.goal },
    });
    return { task, confirmationCard };
  }

  async createTaskAsync(input: {
    userId: string;
    deviceId: string;
    conversationId?: string;
    accountId?: AccountId;
    interpretation: InterpretResult;
  }): Promise<{ task: Task; confirmationCard?: ConfirmationCard }> {
    const now = new Date().toISOString();
    const task: Task = {
      id: parseTaskId(randomUUID()),
      userId: parseUserId(input.userId),
      accountId: input.accountId,
      deviceId: parseDeviceId(input.deviceId),
      conversationId: (input.conversationId ?? undefined) as ConversationId | undefined,
      goal: input.interpretation.goal,
      state: "planned" as TaskState,
      plan: buildPlan(input.interpretation.planSteps),
      currentStepIndex: 0,
      createdAt: now,
      updatedAt: now,
    };

    const needsConfirmation = ["write", "confirm", "draft"].includes(input.interpretation.risk as ToolRisk);

    let confirmationCard: ConfirmationCard | undefined;
    if (needsConfirmation) {
      task.state = "waiting_for_confirmation" as TaskState;
      confirmationCard = {
        actionId: parseActionId(randomUUID()),
        action: input.interpretation.goal,
        consequence: input.interpretation.intent,
        risk: input.interpretation.risk as ToolRisk,
        expiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      };
      task.pendingConfirmation = confirmationCard;
    }

    if (this.useDb) {
      await this.dbCreateTask(task);
    } else {
      this.tasks.set(task.id, task);
    }

    const auditLogger = this.auditLogger ?? defaultAudit;
    await auditLogger.log({
      actor: input.userId,
      accountId: input.accountId,
      resource: `task:${task.id}`,
      action: "create_task",
      tool: undefined,
      result: { state: task.state, goal: task.goal },
    });
    return { task, confirmationCard };
  }

  getTask(taskId: string): Task | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.tasks.get(taskId);
  }

  async getTaskAsync(taskId: string): Promise<Task | undefined> {
    if (this.useDb) {
      const doc = await this.dbGetTask(taskId);
      return doc ?? undefined;
    }
    return this.getTask(taskId);
  }

  // ------------------------------------------------------------------
  // Policy evaluation before executing a step
  // ------------------------------------------------------------------

  async evaluateStep(taskId: string, actor: string, toolId: string, input: unknown, risk: string, platform: string) {
    const task = await this.getTaskAsync(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    const decision = await defaultPolicy.evaluate({
      actor,
      accountId: task.accountId,
      toolId,
      input,
      risk: risk as ToolRisk,
      platform: platform as unknown as Platform,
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
    let task = await this.getTaskAsync(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);

    const transition = validateTransition(task.state, "executing");
    if (!transition.ok) {
      throw new Error(`Cannot execute task in state ${task.state}: ${transition.reason}`);
    }

    const step = currentStep(task);
    if (!step) {
      task.state = "succeeded" as TaskState;
      task.updatedAt = new Date().toISOString();
      if (this.useDb) {
        await this.dbUpdateTask(task);
      } else {
        this.tasks.set(taskId, task);
      }
      return { task, step: undefined, result: null };
    }

    if (step.tool) {
      const tool = defaultRegistry.get(step.tool);
      if (!tool) throw new Error(`Tool not found: ${step.tool}`);
      const { decision } = await this.evaluateStep(taskId, actor, step.tool, {}, step.risk, platform);
      if (decision.decision === "deny") {
        task.state = "rejected" as TaskState;
        task.updatedAt = new Date().toISOString();
        if (this.useDb) {
          await this.dbUpdateTask(task);
        } else {
          this.tasks.set(taskId, task);
        }
        return { task, step, result: { error: "denied by policy", reasons: decision.reasons } };
      }
      if (decision.requiredConfirmation && task.state !== "waiting_for_confirmation") {
        task.state = "waiting_for_confirmation" as TaskState;
        task.updatedAt = new Date().toISOString();
        if (this.useDb) {
          await this.dbUpdateTask(task);
        } else {
          this.tasks.set(taskId, task);
        }
        return { task, step, result: { error: "confirmation required", card: task.pendingConfirmation } };
      }

      let result: unknown;
      try {
        result = await defaultRegistry.execute(step.tool, {});
        task = advanceStep(task);
        task.state = step.status === "failed" ? ("failed" as TaskState) : task.state;
        task.updatedAt = new Date().toISOString();
        if (this.useDb) {
          await this.dbUpdateTask(task);
        } else {
          this.tasks.set(taskId, task);
        }
        const auditLogger = this.auditLogger ?? defaultAudit;
        await auditLogger.log({
          actor,
          accountId: task.accountId,
          resource: `task:${taskId}`,
          action: "execute_step",
          tool: step.tool,
          result,
        });
        return { task, step, result };
      } catch (err) {
        task.state = "failed" as TaskState;
        task.error = err instanceof Error ? err.message : String(err);
        task.updatedAt = new Date().toISOString();
        if (this.useDb) {
          await this.dbUpdateTask(task);
        } else {
          this.tasks.set(taskId, task);
        }
        return { task, step, result: { error: task.error } };
      }
    }

    // Non-tool step: mark succeeded and advance.
    task = advanceStep(task);
    task.updatedAt = new Date().toISOString();
    if (this.useDb) {
      await this.dbUpdateTask(task);
    } else {
      this.tasks.set(taskId, task);
    }
    return { task, step, result: null };
  }

  // ------------------------------------------------------------------
  // Confirm / cancel a pending task
  // ------------------------------------------------------------------

  async confirmTask(taskId: string, actor: string): Promise<{ task: Task; confirmed: boolean }> {
    if (this.useDb) {
      return this.confirmTaskAsync(taskId, actor);
    }
    const task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    if (task.state !== "waiting_for_confirmation") {
      return { task, confirmed: false };
    }
    const transition = validateTransition(task.state, "executing");
    if (!transition.ok) throw new Error(transition.reason!);
    task.state = "executing" as TaskState;
    task.pendingConfirmation = undefined;
    task.updatedAt = new Date().toISOString();
    this.tasks.set(taskId, task);
    await defaultAudit.log({
      actor,
      accountId: task.accountId,
      resource: `task:${taskId}`,
      action: "confirm_task",
      result: { state: task.state },
    });
    return { task, confirmed: true };
  }

  async confirmTaskAsync(taskId: string, actor: string): Promise<{ task: Task; confirmed: boolean }> {
    if (this.useDb) {
      const task = await this.dbGetTask(taskId);
      if (!task) throw new Error(`Task not found: ${taskId}`);
      if (task.state !== "waiting_for_confirmation") {
        return { task, confirmed: false };
      }
      const transition = validateTransition(task.state, "executing");
      if (!transition.ok) throw new Error(transition.reason!);
      task.state = "executing" as TaskState;
      task.pendingConfirmation = undefined;
      task.updatedAt = new Date().toISOString();
      await this.dbUpdateTask(task);
      await defaultAudit.log({
        actor,
        accountId: task.accountId,
        resource: `task:${taskId}`,
        action: "confirm_task",
        result: { state: task.state },
      });
      return { task, confirmed: true };
    }
    return this.confirmTask(taskId, actor);
  }

  async cancelTask(taskId: string, actor: string): Promise<Task> {
    if (this.useDb) {
      return this.cancelTaskAsync(taskId, actor);
    }
    let task = this.tasks.get(taskId);
    if (!task) throw new Error(`Task not found: ${taskId}`);
    const transition = validateTransition(task.state, "cancelled");
    if (!transition.ok) throw new Error(transition.reason!);
    task.state = "cancelled" as TaskState;
    task.updatedAt = new Date().toISOString();
    this.tasks.set(taskId, task);
    await defaultAudit.log({
      actor,
      accountId: task.accountId,
      resource: `task:${taskId}`,
      action: "cancel_task",
      result: { state: task.state },
    });
    return task;
  }

  async cancelTaskAsync(taskId: string, actor: string): Promise<Task> {
    if (this.useDb) {
      const task = await this.dbGetTask(taskId);
      if (!task) throw new Error(`Task not found: ${taskId}`);
      const transition = validateTransition(task.state, "cancelled");
      if (!transition.ok) throw new Error(transition.reason!);
      const updated: Task = { ...task, state: "cancelled" as TaskState, updatedAt: new Date().toISOString() };
      await this.dbUpdateTask(updated);
      await defaultAudit.log({
        actor,
        accountId: task.accountId,
        resource: `task:${taskId}`,
        action: "cancel_task",
        result: { state: "cancelled" },
      });
      return updated;
    }
    return this.cancelTask(taskId, actor);
  }

  listTasks(userId?: string, accountId?: AccountId): Task[] {
    if (this.useDb) {
      return [];
    }
    const all = Array.from(this.tasks.values());
    return all.filter((t) => {
      if (userId && t.userId !== userId) return false;
      if (accountId) {
        // When filtering by account, only return tasks with that exact accountId.
        if (t.accountId !== accountId) return false;
      }
      return true;
    });
  }

  async listTasksAsync(userId?: string, accountId?: AccountId): Promise<Task[]> {
    if (this.useDb) {
      const uid = userId ? parseUserId(userId) : undefined;
      return this.dbListTasks(uid, accountId);
    }
    return Promise.resolve(this.listTasks(userId, accountId));
  }
}

export const defaultOrchestrator = new Orchestrator(
  process.env.DATABASE_URL || process.env.MARK_PG_HOST ? { database: defaultDatabase } : {},
);

// ---------------------------------------------------------------------------
// Phase 12: Emergency stop / kill switch cross-package coordination
//
// Global emergency stop state that all packages must check before performing
// write operations. When activated, all new writes are rejected and existing
// routines/devices are halted. State is durable in PostgreSQL and shared
// across instances. Fail-closed: if state cannot be read, all writes are
// rejected.
// ---------------------------------------------------------------------------

export interface EmergencyStopState {
  active: boolean;
  activatedAt: string | undefined;
  activatedBy: string | undefined;
  reason: string | undefined;
}

// Fixed singleton UUID for the emergency stop state row.
const EMERGENCY_STOP_SINGLETON_ID = "00000000-0000-0000-0000-000000000000";

export class EmergencyStopManager {
  private active = false;
  private activatedAt: string | undefined;
  private activatedBy: string | undefined;
  private reason: string | undefined;
  private readonly database: Database | undefined;

  constructor(options: { database?: Database } = {}) {
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  /** Check if emergency stop is active. All write operations must call this first. */
  async isStopped(): Promise<boolean> {
    if (this.useDb) {
      try {
        const db = this.database!;
        const rows = await db.query<{ active: boolean }>(
          `SELECT active FROM emergency_stop_state WHERE id = $1`,
          [EMERGENCY_STOP_SINGLETON_ID],
        );
        if (rows.length === 0) {
          // No state row — fail closed.
          return true;
        }
        return rows[0]!.active === true;
      } catch {
        // Database error — fail closed.
        return true;
      }
    }
    return this.active;
  }

  /** Get the current emergency stop state. */
  async getState(): Promise<EmergencyStopState> {
    if (this.useDb) {
      try {
        const db = this.database!;
        const rows = await db.query<{
          active: boolean; activated_at?: string; activated_by?: string; reason?: string;
        }>(
          `SELECT active, activated_at, activated_by, reason FROM emergency_stop_state WHERE id = $1`,
          [EMERGENCY_STOP_SINGLETON_ID],
        );
        if (rows.length === 0) {
          return { active: true, activatedAt: undefined, activatedBy: undefined, reason: undefined };
        }
        const r = rows[0]!;
        return {
          active: r.active === true,
          activatedAt: r.activated_at,
          activatedBy: r.activated_by,
          reason: r.reason,
        };
      } catch {
        // Fail closed on database error.
        return { active: true, activatedAt: undefined, activatedBy: undefined, reason: undefined };
      }
    }
    return {
      active: this.active,
      activatedAt: this.activatedAt,
      activatedBy: this.activatedBy,
      reason: this.reason,
    };
  }

  /** Activate emergency stop. Rejects all subsequent writes until cleared. */
  async activate(activatedBy: string, reason?: string): Promise<EmergencyStopState> {
    const now = new Date().toISOString();
    if (this.useDb) {
      const db = this.database!;
      await db.query(
        `INSERT INTO emergency_stop_state (id, active, activated_at, activated_by, reason, updated_at)
         VALUES ($1, true, $2, $3, $4, $2)
         ON CONFLICT (id) DO UPDATE SET active = true, activated_at = $2, activated_by = $3, reason = $4, updated_at = $2`,
        [EMERGENCY_STOP_SINGLETON_ID, now, activatedBy, reason ?? "Emergency stop activated"],
      );
      return this.getState();
    }
    this.active = true;
    this.activatedAt = now;
    this.activatedBy = activatedBy;
    this.reason = reason ?? "Emergency stop activated";
    return this.getStateSync();
  }

  /** Clear emergency stop. Only an authorized and verified operation may clear. */
  async clear(clearedBy: string): Promise<EmergencyStopState> {
    const now = new Date().toISOString();
    if (this.useDb) {
      const db = this.database!;
      await db.query(
        `INSERT INTO emergency_stop_state (id, active, activated_at, activated_by, reason, updated_at)
         VALUES ($1, false, $2, $3, $4, $2)
         ON CONFLICT (id) DO UPDATE SET active = false, activated_at = NULL, activated_by = NULL, reason = NULL, updated_at = $2`,
        [EMERGENCY_STOP_SINGLETON_ID, now, clearedBy, "Emergency stop cleared"],
      );
      return this.getState();
    }
    this.active = false;
    this.activatedAt = undefined;
    this.activatedBy = undefined;
    this.reason = undefined;
    return this.getStateSync();
  }

  /** Synchronous state for in-memory mode. */
  private getStateSync(): EmergencyStopState {
    return {
      active: this.active,
      activatedAt: this.activatedAt,
      activatedBy: this.activatedBy,
      reason: this.reason,
    };
  }

  /** Middleware-style check: throws if emergency stop is active. */
  async requireNotStopped(): Promise<void> {
    if (await this.isStopped()) {
      const state = await this.getState();
      throw new Error(
        `Emergency stop is active (activated by ${state.activatedBy ?? "unknown"}${
          state.reason ? `: ${state.reason}` : ""
        }). All write operations are rejected.`
      );
    }
  }
}

export const defaultEmergencyStop = new EmergencyStopManager();
