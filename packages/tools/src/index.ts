import { z } from "zod";
import type {
  Tool,
  ToolRisk,
  ConfirmationRule,
  Platform,
  TaskState,
} from "../../schemas/src/index.ts";
import type { DomainTool } from "../../domain/src/index.ts";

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
// Default registry with example tools registered
// ---------------------------------------------------------------------------

export const defaultRegistry = new ToolRegistry();
defaultRegistry.register(searchWebTool);
defaultRegistry.register(getCalendarTool);
defaultRegistry.register(extractDocumentTool);
defaultRegistry.register(draftEmailTool);
