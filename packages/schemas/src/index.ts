import { z } from "zod";

// ---------------------------------------------------------------------------
// Base identifiers (branded UUIDs)
// ---------------------------------------------------------------------------

export const IdSchema = z.string().uuid();
export type Id = z.infer<typeof IdSchema>;

export const UserIdSchema = IdSchema.brand("UserId");
export type UserId = z.infer<typeof UserIdSchema>;

export const DeviceIdSchema = IdSchema.brand("DeviceId");
export type DeviceId = z.infer<typeof DeviceIdSchema>;

export const TaskIdSchema = IdSchema.brand("TaskId");
export type TaskId = z.infer<typeof TaskIdSchema>;

export const ActionIdSchema = IdSchema.brand("ActionId");
export type ActionId = z.infer<typeof ActionIdSchema>;

export const MemoryIdSchema = IdSchema.brand("MemoryId");
export type MemoryId = z.infer<typeof MemoryIdSchema>;

export const IntegrationIdSchema = IdSchema.brand("IntegrationId");
export type IntegrationId = z.infer<typeof IntegrationIdSchema>;

export const AccountIdSchema = IdSchema.brand("AccountId");
export type AccountId = z.infer<typeof AccountIdSchema>;

export const ToolIdSchema = IdSchema.brand("ToolId");
export type ToolId = z.infer<typeof ToolIdSchema>;

export const ConversationIdSchema = IdSchema.brand("ConversationId");
export type ConversationId = z.infer<typeof ConversationIdSchema>;

// ---------------------------------------------------------------------------
// Enums / discriminated unions
// ---------------------------------------------------------------------------

export const TaskStateSchema = z.enum([
  "planned",
  "waiting_for_permission",
  "waiting_for_confirmation",
  "executing",
  "succeeded",
  "pending",
  "rejected",
  "failed",
  "timed_out",
  "not_found",
  "ambiguous",
  "cancelled",
  "needs_human_review",
]);
export type TaskState = z.infer<typeof TaskStateSchema>;

export const ToolRiskSchema = z.enum(["read", "draft", "confirm", "write"]);
export type ToolRisk = z.infer<typeof ToolRiskSchema>;

export const MessageRoleSchema = z.enum(["user", "assistant", "system", "tool"]);
export type MessageRole = z.infer<typeof MessageRoleSchema>;

export const ConfirmationRuleSchema = z.enum([
  "always",
  "never",
  "routine_only",
  "consequential",
]);
export type ConfirmationRule = z.infer<typeof ConfirmationRuleSchema>;

export const PolicyDecisionSchema = z.enum(["allow", "deny", "confirm"]);
export type PolicyDecision = z.infer<typeof PolicyDecisionSchema>;

export const MemoryCategorySchema = z.enum([
  "temporary",
  "active_task",
  "personal_fact",
  "preference",
  "routine",
  "project",
  "business_knowledge",
  "device_metadata",
  "audit_history",
]);
export type MemoryCategory = z.infer<typeof MemoryCategorySchema>;

export const PlatformSchema = z.enum([
  "android",
  "ios",
  "ipados",
  "macos",
  "windows",
  "linux",
  "web",
  "desktop",
  "mobile",
  "wearable",
  "vehicle",
  "robot",
  "sensor",
]);
export type Platform = z.infer<typeof PlatformSchema>;

// ---------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------

export const MessageSchema = z.object({
  id: IdSchema,
  conversationId: ConversationIdSchema,
  role: MessageRoleSchema,
  content: z.string(),
  toolCalls: z.array(z.any()).optional(),
  toolResult: z.any().optional(),
  sources: z.array(z.string()).optional(),
  createdAt: z.string().datetime(),
});
export type Message = z.infer<typeof MessageSchema>;

export const ConversationSchema = z.object({
  id: ConversationIdSchema,
  userId: UserIdSchema,
  deviceId: DeviceIdSchema,
  title: z.string().optional(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type Conversation = z.infer<typeof ConversationSchema>;

export const PlanStepSchema = z.object({
  step: z.number().int().positive(),
  action: z.string(),
  tool: z.string().optional(),
  risk: ToolRiskSchema,
  expectedResult: z.string().optional(),
  verification: z.string().optional(),
  status: z.enum(["planned", "in_progress", "succeeded", "failed", "skipped"]).default("planned"),
});
export type PlanStep = z.infer<typeof PlanStepSchema>;

export const TaskSchema = z.object({
  id: TaskIdSchema,
  userId: UserIdSchema,
  deviceId: DeviceIdSchema,
  conversationId: ConversationIdSchema.optional(),
  goal: z.string(),
  state: TaskStateSchema,
  plan: z.array(PlanStepSchema).optional(),
  currentStepIndex: z.number().int().nonnegative().optional(),
  pendingConfirmation: z.any().optional(),
  error: z.string().optional(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type Task = z.infer<typeof TaskSchema>;

export const ToolSchema = z.object({
  id: ToolIdSchema,
  name: z.string(),
  description: z.string(),
  inputSchema: z.any(),
  outputSchema: z.any().optional(),
  auth: z.string().default("none"),
  risk: ToolRiskSchema,
  platforms: z.array(PlatformSchema).default([PlatformSchema.enum["web"]]),
  confirmationRule: ConfirmationRuleSchema.default("consequential"),
  timeoutMs: z.number().int().positive().default(30000),
  retries: z.number().int().nonnegative().default(3),
  idempotent: z.boolean().default(false),
  readOnly: z.boolean().default(true),
});
export type Tool = z.infer<typeof ToolSchema>;

export const MemorySchema = z.object({
  id: MemoryIdSchema,
  userId: UserIdSchema,
  category: MemoryCategorySchema,
  content: z.any(),
  source: z.string(),
  timestamp: z.string().datetime(),
  purpose: z.string(),
  retentionPolicy: z.string(),
  visibility: z.string(),
  deletionControl: z.boolean(),
});
export type Memory = z.infer<typeof MemorySchema>;

export const IntegrationSchema = z.object({
  id: IntegrationIdSchema,
  userId: UserIdSchema,
  provider: z.string(),
  scopes: z.array(z.string()).default(["read_only"]),
  tokenScope: z.string().optional(),
  connectedAt: z.string().datetime().optional(),
});
export type Integration = z.infer<typeof IntegrationSchema>;

export const DeviceSchema = z.object({
  id: DeviceIdSchema,
  userId: UserIdSchema,
  platform: PlatformSchema,
  capabilities: z.array(z.string()).default([]),
  pairedAt: z.string().datetime().optional(),
});
export type Device = z.infer<typeof DeviceSchema>;

export const CapabilitySchema = z.object({
  deviceId: DeviceIdSchema,
  capability: z.string(),
  available: z.boolean(),
  detail: z.any().optional(),
});
export type Capability = z.infer<typeof CapabilitySchema>;

export const AuditEventSchema = z.object({
  id: IdSchema,
  actor: z.string(),
  accountId: AccountIdSchema.optional(),
  resource: z.string(),
  action: z.string(),
  when: z.string().datetime(),
  policy: z.string().optional(),
  tool: z.string().optional(),
  result: z.any().optional(),
});
export type AuditEvent = z.infer<typeof AuditEventSchema>;

// ---------------------------------------------------------------------------
// Service request/response contracts
// ---------------------------------------------------------------------------

export const InterpretRequestSchema = z.object({
  text: z.string(),
  userId: UserIdSchema,
  deviceId: DeviceIdSchema,
  conversationId: ConversationIdSchema.optional(),
});
export type InterpretRequest = z.infer<typeof InterpretRequestSchema>;

export const PolicyRequestSchema = z.object({
  actor: z.string(),
  accountId: AccountIdSchema.optional(),
  toolId: z.string(),
  input: z.any(),
  risk: ToolRiskSchema,
  platform: PlatformSchema,
});
export type PolicyRequest = z.infer<typeof PolicyRequestSchema>;

export const PolicyResponseSchema = z.object({
  decision: PolicyDecisionSchema,
  reasons: z.array(z.string()),
  requiredConfirmation: z.boolean(),
  idempotencyKey: z.string().optional(),
});
export type PolicyResponse = z.infer<typeof PolicyResponseSchema>;

export const ConfirmationCardSchema = z.object({
  actionId: ActionIdSchema,
  action: z.string(),
  account: z.string().optional(),
  recipient: z.string().optional(),
  content: z.string().optional(),
  amount: z.string().optional(),
  device: z.string().optional(),
  consequence: z.string(),
  risk: ToolRiskSchema,
  expiresAt: z.string().datetime(),
});
export type ConfirmationCard = z.infer<typeof ConfirmationCardSchema>;

export const CapabilityRegistryResponseSchema = z.object({
  deviceId: DeviceIdSchema,
  platform: PlatformSchema,
  capabilities: z.array(CapabilitySchema),
});
export type CapabilityRegistryResponse = z.infer<typeof CapabilityRegistryResponseSchema>;

export const RoutineSchema = z.object({
  id: IdSchema,
  userId: UserIdSchema,
  name: z.string(),
  steps: z.array(z.any()),
  dataSources: z.array(z.string()).default([]),
  devices: z.array(z.string()).default([]),
  accounts: z.array(z.string()).default([]),
  recipients: z.array(z.string()).default([]),
  timeWindow: z.string().optional(),
  spendingLimit: z.string().optional(),
  allowedSideEffects: z.array(z.string()).default([]),
  confirmationPolicy: ConfirmationRuleSchema,
  expiresAt: z.string().datetime().optional(),
  killSwitch: z.boolean().default(true),
});
export type Routine = z.infer<typeof RoutineSchema>;

// ---------------------------------------------------------------------------
// Helper: current UTC ISO timestamp
// ---------------------------------------------------------------------------

export const nowIso = (): string => new Date().toISOString();

// ---------------------------------------------------------------------------
// Re-export everything as a contracts namespace for convenience
// ---------------------------------------------------------------------------

export const Contracts = {
  Id: IdSchema,
  UserId: UserIdSchema,
  DeviceId: DeviceIdSchema,
  TaskId: TaskIdSchema,
  ActionId: ActionIdSchema,
  MemoryId: MemoryIdSchema,
  IntegrationId: IntegrationIdSchema,
  ToolId: ToolIdSchema,
  ConversationId: ConversationIdSchema,
  TaskState: TaskStateSchema,
  ToolRisk: ToolRiskSchema,
  MessageRole: MessageRoleSchema,
  ConfirmationRule: ConfirmationRuleSchema,
  PolicyDecision: PolicyDecisionSchema,
  MemoryCategory: MemoryCategorySchema,
  Platform: PlatformSchema,
  Message: MessageSchema,
  Conversation: ConversationSchema,
  PlanStep: PlanStepSchema,
  Task: TaskSchema,
  Tool: ToolSchema,
  Memory: MemorySchema,
  Integration: IntegrationSchema,
  Device: DeviceSchema,
  Capability: CapabilitySchema,
  AuditEvent: AuditEventSchema,
  InterpretRequest: InterpretRequestSchema,
  PolicyRequest: PolicyRequestSchema,
  PolicyResponse: PolicyResponseSchema,
  ConfirmationCard: ConfirmationCardSchema,
  CapabilityRegistryResponse: CapabilityRegistryResponseSchema,
  Routine: RoutineSchema,
} as const;
