import { z } from "zod";
import type {
  Tool,
  ToolId,
  ToolRisk,
  ConfirmationRule,
  Platform,
  AccountId,
} from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
import {
  parseUserId,
} from "../../schemas/src/index.ts";
import { defaultIntegrations } from "../../integrations/src/index.ts";

// ---------------------------------------------------------------------------
// Typed integration client interfaces (avoid `as any` casts).
// Each integration only implements the methods relevant to its provider.
// ---------------------------------------------------------------------------

interface EmailClient {
  sendEmail(input: unknown): Promise<unknown>;
  draftEmail(input: unknown): Promise<unknown>;
  getEmail(input: unknown): Promise<unknown>;
}

interface CalendarClient {
  createEvent(input: unknown): Promise<unknown>;
  cancelEvent(input: unknown): Promise<unknown>;
}

interface ContactsClient {
  getContact(input: unknown): Promise<unknown>;
}

interface FilesClient {
  createDraft(input: unknown): Promise<unknown>;
  editFile(input: unknown): Promise<unknown>;
  deleteFile(input: unknown): Promise<unknown>;
}

function asEmailClient(client: unknown): EmailClient {
  return client as EmailClient;
}
function asCalendarClient(client: unknown): CalendarClient {
  return client as CalendarClient;
}
function asContactsClient(client: unknown): ContactsClient {
  return client as ContactsClient;
}
function asFilesClient(client: unknown): FilesClient {
  return client as FilesClient;
}

// ---------------------------------------------------------------------------
// Tool definition (typed contract per spec section 3.6)
// ---------------------------------------------------------------------------

export interface ToolDefinition {
  id: string;
  name: string;
  description: string;
  inputSchema: z.ZodTypeAny;
  outputSchema?: z.ZodTypeAny;
  auth: string;
  risk: ToolRisk;
  platforms: Platform[];
  confirmationRule: ConfirmationRule;
  timeoutMs: number;
  retries: number;
  idempotent: boolean;
  readOnly: boolean;
  execute: (input: unknown) => Promise<unknown>;
}

// ---------------------------------------------------------------------------
// Tool execution result with tenant isolation metadata
// ---------------------------------------------------------------------------

export interface ToolExecutionRecord {
  id: string;
  toolId: string;
  userId: string;
  accountId?: AccountId;
  input: unknown;
  output: unknown;
  status: "ok" | "error";
  error?: string;
  createdAt: string;
}

// ---------------------------------------------------------------------------
// Registry with dual-mode persistence
// ---------------------------------------------------------------------------

export class ToolRegistry {
  private tools = new Map<string, ToolDefinition>();
  private executions: ToolExecutionRecord[] = [];
  private readonly database: Database | undefined;

  constructor(options: { database?: Database } = {}) {
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbRecordExecution(r: ToolExecutionRecord): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO tool_executions (id, tool_id, user_id, account_id, input, output, status, error, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        r.id, r.toolId, r.userId, r.accountId ?? null,
        JSON.stringify(r.input), r.output ? JSON.stringify(r.output) : null,
        r.status, r.error ?? null, r.createdAt,
      ],
    );
  }

  private async dbListExecutions(toolId?: string, accountId?: AccountId): Promise<ToolExecutionRecord[]> {
    if (!this.database) return [];
    let sql = `SELECT id, tool_id AS "toolId", user_id AS "userId", account_id AS "accountId",
                     input, output, status, error, created_at AS "createdAt"
               FROM tool_executions`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (toolId) {
      conditions.push(`tool_id = $${params.length + 1}`);
      params.push(toolId);
    }
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY created_at DESC LIMIT 10000`;
    const rows = await this.database.query<ToolExecutionRecord & { input: unknown; output: unknown }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      toolId: r.toolId,
      userId: r.userId,
      accountId: r.accountId,
      input: typeof r.input === "string" ? JSON.parse(r.input) : r.input,
      output: r.output ? (typeof r.output === "string" ? JSON.parse(r.output) : r.output) : undefined,
      status: r.status,
      error: r.error,
      createdAt: r.createdAt,
    }));
  }

  /** Register a tool after validating its definition. */
  register(def: ToolDefinition): void {
    // Validate id is a non-empty string identifier.
    if (typeof def.id !== "string" || def.id.length === 0) {
      throw new Error("Tool id must be a non-empty string");
    }

    // Validate inputSchema is a Zod schema.
    if (!def.inputSchema || typeof def.inputSchema.parse !== "function") {
      throw new Error(`Tool ${def.id}: inputSchema must be a Zod schema`);
    }

    // Validate outputSchema (if present) is a Zod schema.
    if (def.outputSchema !== undefined && typeof def.outputSchema.parse !== "function") {
      throw new Error(`Tool ${def.id}: outputSchema must be a Zod schema`);
    }

    // Validate execute is a function.
    if (typeof def.execute !== "function") {
      throw new Error(`Tool ${def.id}: execute must be a function`);
    }

    // Reject duplicate IDs.
    if (this.tools.has(def.id)) {
      throw new Error(`Tool already registered: ${def.id}`);
    }

    this.tools.set(def.id, def);
  }

  get(id: string): ToolDefinition | undefined {
    return this.tools.get(id);
  }

  list(): ToolDefinition[] {
    return Array.from(this.tools.values());
  }

  toContract(def: ToolDefinition): Tool {
    return {
      id: def.id as ToolId,
      name: def.name,
      description: def.description,
      inputSchema: def.inputSchema,
      outputSchema: def.outputSchema ?? undefined,
      auth: def.auth,
      risk: def.risk,
      platforms: def.platforms,
      confirmationRule: def.confirmationRule,
      timeoutMs: def.timeoutMs,
      retries: def.retries,
      idempotent: def.idempotent,
      readOnly: def.readOnly,
    };
  }

  /** Execute a tool: validate input, run, validate output. */
  async execute(id: string, input: unknown): Promise<unknown> {
    const def = this.tools.get(id);
    if (!def) throw new Error(`Unknown tool: ${id}`);

    // Validate input against the tool's input schema.
    const validatedInput = def.inputSchema.parse(input);

    let result: unknown;
    try {
      result = await def.execute(validatedInput);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const record: ToolExecutionRecord = {
        id: crypto.randomUUID(),
        toolId: id,
        userId: "",
        accountId: undefined,
        input: validatedInput,
        output: undefined,
        status: "error",
        error: errMsg,
        createdAt: new Date().toISOString(),
      };
      if (this.useDb) {
        // DB write must succeed; never swallow persistence errors.
        await this.dbRecordExecution(record);
      } else {
        this.executions.push(record);
      }
      throw new Error(`Tool ${id} execution failed: ${errMsg}`);
    }

    // Validate output against the tool's output schema (if declared).
    if (def.outputSchema !== undefined) {
      result = def.outputSchema.parse(result);
    }

    const record: ToolExecutionRecord = {
      id: crypto.randomUUID(),
      toolId: id,
      userId: "",
      accountId: undefined,
      input: validatedInput,
      output: result,
      status: "ok",
      createdAt: new Date().toISOString(),
    };
    if (this.useDb) {
      // DB write must succeed; never swallow persistence errors.
      await this.dbRecordExecution(record);
    } else {
      this.executions.push(record);
    }
    return result;
  }

  /** Execute a tool with tenant context (userId + accountId). */
  async executeWithContext(
    id: string,
    input: unknown,
    userId: string,
    accountId?: AccountId,
  ): Promise<unknown> {
    const def = this.tools.get(id);
    if (!def) throw new Error(`Unknown tool: ${id}`);

    const validatedInput = def.inputSchema.parse(input);

    let result: unknown;
    try {
      result = await def.execute(validatedInput);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const record: ToolExecutionRecord = {
        id: crypto.randomUUID(),
        toolId: id,
        userId,
        accountId,
        input: validatedInput,
        output: undefined,
        status: "error",
        error: errMsg,
        createdAt: new Date().toISOString(),
      };
      if (this.useDb) {
        // DB write must succeed; never swallow persistence errors.
        await this.dbRecordExecution(record);
      } else {
        this.executions.push(record);
      }
      throw new Error(`Tool ${id} execution failed: ${errMsg}`);
    }

    if (def.outputSchema !== undefined) {
      result = def.outputSchema.parse(result);
    }

    const record: ToolExecutionRecord = {
      id: crypto.randomUUID(),
      toolId: id,
      userId,
      accountId,
      input: validatedInput,
      output: result,
      status: "ok",
      createdAt: new Date().toISOString(),
    };
    if (this.useDb) {
      // DB write must succeed; never swallow persistence errors.
      await this.dbRecordExecution(record);
    } else {
      this.executions.push(record);
    }
    return result;
  }

  listExecutions(toolId?: string, accountId?: AccountId): ToolExecutionRecord[] {
    if (this.useDb) {
      return [];
    }
    return this.executions.filter((e) => {
      if (toolId && e.toolId !== toolId) return false;
      if (accountId && (!e.accountId || e.accountId !== accountId)) return false;
      return true;
    });
  }

  async listExecutionsAsync(toolId?: string, accountId?: AccountId): Promise<ToolExecutionRecord[]> {
    if (this.useDb) {
      return this.dbListExecutions(toolId, accountId);
    }
    return Promise.resolve(this.listExecutions(toolId, accountId));
  }
}

// ---------------------------------------------------------------------------
// Example tools (spec section 3.6 families)
// ---------------------------------------------------------------------------

const SearchWebInput = z.object({
  query: z.string().min(1),
  limit: z.number().int().min(1).max(10).default(5),
});

export const searchWebTool: ToolDefinition = {
  id: "search_web",
  name: "Search the web",
  description: "Search current public information and return sources.",
  inputSchema: SearchWebInput,
  outputSchema: z.object({
    results: z.array(
      z.object({ title: z.string(), url: z.string(), snippet: z.string() })
    ),
  }),
  auth: "none",
  risk: "read",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "never",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: true,
  async execute(input) {
    const { query, limit } = SearchWebInput.parse(input);
    // Mock implementation — replace with a real search integration.
    const results = Array.from({ length: Math.min(limit, 5) }, (_, i) => ({
      title: `Result ${i + 1} for "${query}"`,
      url: `https://example.com/result/${i + 1}`,
      snippet: `Authoritative public result ${i + 1} related to: ${query}`,
    }));
    return { results };
  },
};

const GetCalendarInput = z.object({
  date: z.string().datetime().optional(),
});

export const getCalendarTool: ToolDefinition = {
  id: "get_calendar",
  name: "Read calendar",
  description: "Read the user's calendar events (read-only).",
  inputSchema: GetCalendarInput,
  outputSchema: z.object({
    events: z.array(
      z.object({ title: z.string(), startsAt: z.string(), endsAt: z.string() })
    ),
  }),
  auth: "oauth",
  risk: "read",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "never",
  timeoutMs: 10000,
  retries: 2,
  idempotent: true,
  readOnly: true,
  async execute(input) {
    const { date } = GetCalendarInput.parse(input);
    return {
      events: [
        { title: "Client briefing prep", startsAt: date ?? new Date().toISOString(), endsAt: new Date(Date.now() + 3600000).toISOString() },
      ],
    };
  },
};

const ExtractDocumentInput = z.object({
  documentId: z.string(),
});

export const extractDocumentTool: ToolDefinition = {
  id: "extract_document",
  name: "Extract document",
  description: "Extract text and structure from an approved document.",
  inputSchema: ExtractDocumentInput,
  outputSchema: z.object({ text: z.string(), summary: z.string().optional() }),
  auth: "none",
  risk: "read",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "never",
  timeoutMs: 20000,
  retries: 2,
  idempotent: true,
  readOnly: true,
  async execute(input) {
    const { documentId } = ExtractDocumentInput.parse(input);
    return {
      text: `Extracted content for document ${documentId}`,
      summary: `Summary of document ${documentId}`,
    };
  },
};

const DraftEmailInput = z.object({
  to: z.string().email(),
  subject: z.string(),
  body: z.string(),
});

export const draftEmailTool: ToolDefinition = {
  id: "draft_email",
  name: "Draft email",
  description: "Draft an email (requires confirmation before sending).",
  inputSchema: DraftEmailInput,
  outputSchema: z.object({ draftId: z.string(), status: z.literal("drafted") }),
  auth: "oauth",
  risk: "draft",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "consequential",
  timeoutMs: 10000,
  retries: 2,
  idempotent: false,
  readOnly: false,
  async execute(input) {
    const { to, subject, body } = DraftEmailInput.parse(input);
    return { draftId: `draft_${crypto.randomUUID()}`, status: "drafted" as const, to, subject, body };
  },
};

// ---------------------------------------------------------------------------
// Integration-backed tools (Phase 3). Each resolves its provider client from
// the integration registry using userId + provider in the input, then delegates
// to the typed integration client. Read-only by default; writes require
// confirmation via the policy engine.
// ---------------------------------------------------------------------------

const IntegrationBaseInput = z.object({
  userId: z.string().min(1),
  accountId: z.string().optional(),
  provider: z.string().min(1),
});

const SendEmailInput = IntegrationBaseInput.extend({
  to: z.string().email(),
  cc: z.array(z.string().email()).optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
  idempotencyKey: z.string().optional(),
});

export const sendEmailTool: ToolDefinition = {
  id: "send_email",
  name: "Send email",
  description: "Send an email through a connected email integration (always requires confirmation).",
  inputSchema: SendEmailInput,
  outputSchema: z.object({ id: z.string(), status: z.string(), to: z.string(), subject: z.string() }),
  auth: "oauth",
  risk: "write",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "always",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: false,
  async execute(input) {
    const { userId, provider, ...rest } = SendEmailInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("sendEmail" in client)) throw new Error(`${provider} integration does not support send_email`);
    return asEmailClient(client).sendEmail(rest);
  },
};

const CreateEventInput = IntegrationBaseInput.extend({
  title: z.string().min(1),
  attendees: z.array(z.string().email()).optional(),
  startsAt: z.string().datetime(),
  endsAt: z.string().datetime(),
  location: z.string().optional(),
  idempotencyKey: z.string().optional(),
});

export const createEventTool: ToolDefinition = {
  id: "create_event",
  name: "Create calendar event",
  description: "Create a calendar event through a connected calendar integration.",
  inputSchema: CreateEventInput,
  outputSchema: z.object({ id: z.string(), status: z.string(), title: z.string(), startsAt: z.string(), endsAt: z.string() }),
  auth: "oauth",
  risk: "write",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "always",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: false,
  async execute(input) {
    const { userId, provider, ...rest } = CreateEventInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("createEvent" in client)) throw new Error(`${provider} integration does not support create_event`);
    return asCalendarClient(client).createEvent(rest);
  },
};

const CancelEventInput = IntegrationBaseInput.extend({
  eventId: z.string().min(1),
});

export const cancelEventTool: ToolDefinition = {
  id: "cancel_event",
  name: "Cancel calendar event",
  description: "Cancel a calendar event through a connected calendar integration.",
  inputSchema: CancelEventInput,
  outputSchema: z.object({ id: z.string(), status: z.string(), title: z.string() }),
  auth: "oauth",
  risk: "write",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "always",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: false,
  async execute(input) {
    const { userId, provider, eventId } = CancelEventInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("cancelEvent" in client)) throw new Error(`${provider} integration does not support cancel_event`);
    return asCalendarClient(client).cancelEvent(eventId);
  },
};

const GetContactInput = IntegrationBaseInput.extend({
  query: z.string().min(1),
  limit: z.number().int().min(1).max(20).default(10),
});

export const getContactTool: ToolDefinition = {
  id: "get_contact",
  name: "Get contact",
  description: "Look up a contact through a connected contacts integration (read-only).",
  inputSchema: GetContactInput,
  outputSchema: z.object({ query: z.string(), contacts: z.array(z.unknown()), count: z.number() }),
  auth: "oauth",
  risk: "read",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "never",
  timeoutMs: 10000,
  retries: 2,
  idempotent: true,
  readOnly: true,
  async execute(input) {
    const { userId, provider, ...rest } = GetContactInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("getContact" in client)) throw new Error(`${provider} integration does not support get_contact`);
    return asContactsClient(client).getContact(rest);
  },
};

const CreateDraftFileInput = IntegrationBaseInput.extend({
  path: z.string().min(1),
  content: z.string(),
});

export const createDraftFileTool: ToolDefinition = {
  id: "create_draft",
  name: "Create draft file",
  description: "Create a draft file through a connected files integration.",
  inputSchema: CreateDraftFileInput,
  outputSchema: z.object({ path: z.string(), status: z.string(), updatedAt: z.string() }),
  auth: "oauth",
  risk: "draft",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "consequential",
  timeoutMs: 15000,
  retries: 2,
  idempotent: false,
  readOnly: false,
  async execute(input) {
    const { userId, provider, ...rest } = CreateDraftFileInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("createDraft" in client)) throw new Error(`${provider} integration does not support create_draft`);
    return asFilesClient(client).createDraft(rest);
  },
};

const EditFileInput = IntegrationBaseInput.extend({
  path: z.string().min(1),
  content: z.string(),
});

export const editFileTool: ToolDefinition = {
  id: "edit_file",
  name: "Edit file",
  description: "Edit a file through a connected files integration.",
  inputSchema: EditFileInput,
  outputSchema: z.object({ path: z.string(), status: z.string(), updatedAt: z.string() }),
  auth: "oauth",
  risk: "write",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "always",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: false,
  async execute(input) {
    const { userId, provider, ...rest } = EditFileInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("editFile" in client)) throw new Error(`${provider} integration does not support edit_file`);
    return asFilesClient(client).editFile(rest);
  },
};

const DeleteFileInput = IntegrationBaseInput.extend({
  path: z.string().min(1),
});

export const deleteFileTool: ToolDefinition = {
  id: "delete_file",
  name: "Delete file",
  description: "Delete a file through a connected files integration.",
  inputSchema: DeleteFileInput,
  outputSchema: z.object({ path: z.string(), status: z.string() }),
  auth: "oauth",
  risk: "write",
  platforms: ["web", "desktop", "mobile"],
  confirmationRule: "always",
  timeoutMs: 15000,
  retries: 2,
  idempotent: true,
  readOnly: false,
  async execute(input) {
    const { userId, provider, ...rest } = DeleteFileInput.parse(input);
    const client = await defaultIntegrations.getAsync(parseUserId(userId), provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!("deleteFile" in client)) throw new Error(`${provider} integration does not support delete_file`);
    return asFilesClient(client).deleteFile(rest);
  },
};

// ---------------------------------------------------------------------------
// Default registry with example tools registered
// ---------------------------------------------------------------------------

export const defaultRegistry = new ToolRegistry();
defaultRegistry.register(searchWebTool);
defaultRegistry.register(getCalendarTool);
defaultRegistry.register(extractDocumentTool);
defaultRegistry.register(draftEmailTool);
defaultRegistry.register(sendEmailTool);
defaultRegistry.register(createEventTool);
defaultRegistry.register(cancelEventTool);
defaultRegistry.register(getContactTool);
defaultRegistry.register(createDraftFileTool);
defaultRegistry.register(editFileTool);
defaultRegistry.register(deleteFileTool);
