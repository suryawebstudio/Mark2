import { z } from "zod";
import type {
  Tool,
  ToolRisk,
  ConfirmationRule,
  Platform,
  TaskState,
} from "../../schemas/src/index.ts";
import type { DomainTool } from "../../domain/src/index.ts";
import { defaultIntegrations } from "../../integrations/src/index.ts";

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
// Registry
// ---------------------------------------------------------------------------

export class ToolRegistry {
  private tools = new Map<string, ToolDefinition>();

  register(def: ToolDefinition): void {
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
      id: def.id as any,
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

  async execute(id: string, input: unknown): Promise<unknown> {
    const def = this.tools.get(id);
    if (!def) throw new Error(`Unknown tool: ${id}`);
    return def.execute(input);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).sendEmail) throw new Error(`${provider} integration does not support send_email`);
    return (client as any).sendEmail(rest);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).createEvent) throw new Error(`${provider} integration does not support create_event`);
    return (client as any).createEvent(rest);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).cancelEvent) throw new Error(`${provider} integration does not support cancel_event`);
    return (client as any).cancelEvent(eventId);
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
  outputSchema: z.object({ query: z.string(), contacts: z.array(z.any()), count: z.number() }),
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).getContact) throw new Error(`${provider} integration does not support get_contact`);
    return (client as any).getContact(rest);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).createDraft) throw new Error(`${provider} integration does not support create_draft`);
    return (client as any).createDraft(rest);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).editFile) throw new Error(`${provider} integration does not support edit_file`);
    return (client as any).editFile(rest);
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
    const client = defaultIntegrations.get(userId as any, provider);
    if (!client) throw new Error(`${provider} integration not connected for user ${userId}`);
    if (!(client as any).deleteFile) throw new Error(`${provider} integration does not support delete_file`);
    return (client as any).deleteFile(rest);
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

