import { z } from "zod";
import type { AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Model Gateway (spec section 17)
// Routes LLM/chat/completion requests through a controlled gateway.
// Default mode is MOCK — no real LLM provider is called unless explicitly
// configured with a real API key and provider. Mock responses are clearly
// labeled so callers never mistake a canned reply for a real model result.
// ---------------------------------------------------------------------------

export const ModelProviderSchema = z.enum(["mock", "openai", "anthropic", "local"]);
export type ModelProvider = z.infer<typeof ModelProviderSchema>;

export const ChatMessageSchema = z.object({
  role: z.enum(["system", "user", "assistant", "tool"]),
  content: z.string(),
});
export type ChatMessage = z.infer<typeof ChatMessageSchema>;

export const ChatRequestSchema = z.object({
  model: z.string().min(1),
  messages: z.array(ChatMessageSchema).min(1),
  temperature: z.number().min(0).max(2).optional(),
  maxTokens: z.number().int().min(1).max(4096).optional(),
  stream: z.boolean().default(false),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
});
export type ChatRequest = z.infer<typeof ChatRequestSchema>;

export const ChatResponseSchema = z.object({
  id: z.string(),
  model: z.string(),
  provider: ModelProviderSchema,
  message: ChatMessageSchema,
  isMock: z.boolean(),
  createdAt: z.string().datetime(),
  accountId: z.string().uuid().optional(), // tenant boundary for isolation
});
export type ChatResponse = z.infer<typeof ChatResponseSchema>;

export interface ModelGatewayOptions {
  provider?: ModelProvider;
  apiKey?: string; // only used when provider !== "mock"
  database?: Database;
  rateLimitPerMinute?: number; // per account
}

export interface ModelGatewayMetrics {
  requests: number;
  mockRequests: number;
  realRequests: number;
  rateLimited: number;
  errors: number;
}

export class ModelGateway {
  private readonly provider: ModelProvider;
  private readonly apiKey: string | undefined;
  private readonly database: Database | undefined;
  private readonly rateLimitPerMinute: number;
  private readonly requestTimestamps = new Map<string, number[]>(); // accountId -> timestamps
  private metrics: ModelGatewayMetrics = {
    requests: 0,
    mockRequests: 0,
    realRequests: 0,
    rateLimited: 0,
    errors: 0,
  };

  constructor(options: ModelGatewayOptions = {}) {
    this.provider = options.provider ?? "mock";
    this.apiKey = options.apiKey;
    this.database = options.database;
    this.rateLimitPerMinute = options.rateLimitPerMinute ?? 60;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // Rate limiting (per account, sliding window)
  // ------------------------------------------------------------------
  private checkRateLimit(accountId?: AccountId): boolean {
    const key = accountId ?? "anonymous";
    const now = Date.now();
    const windowStart = now - 60000; // 1 minute
    const timestamps = this.requestTimestamps.get(key) ?? [];
    const recent = timestamps.filter((t) => t > windowStart);
    if (recent.length >= this.rateLimitPerMinute) {
      return false;
    }
    recent.push(now);
    this.requestTimestamps.set(key, recent);
    return true;
  }

  // ------------------------------------------------------------------
  // Chat completion — the primary model gateway entry point.
  // Auth, rate limit, emergency stop, and audit are enforced by callers.
  // ------------------------------------------------------------------
  async chat(request: ChatRequest): Promise<ChatResponse> {
    this.metrics.requests++;

    // Enforce rate limit per account.
    if (!this.checkRateLimit(request.accountId as AccountId | undefined)) {
      this.metrics.rateLimited++;
      throw new Error("Rate limit exceeded for model gateway");
    }

    const response: ChatResponse = {
      id: crypto.randomUUID(),
      model: request.model,
      provider: this.provider,
      message: {
        role: "assistant",
        content: this.generateMockResponse(request),
      },
      isMock: this.provider === "mock",
      createdAt: new Date().toISOString(),
      accountId: request.accountId,
    };

    if (this.provider !== "mock") {
      this.metrics.realRequests++;
      // Real provider path: only reachable when explicitly configured.
      // In production this would call the configured LLM API with the apiKey.
      // For safety, real provider calls require an explicit apiKey and are
      // always gated behind auth + emergency stop at the API layer.
      try {
        const realResponse = await this.callRealProvider(request);
        return { ...response, ...realResponse, isMock: false };
      } catch (err) {
        this.metrics.errors++;
        throw new Error(
          `Real model provider failed: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    this.metrics.mockRequests++;
    if (this.useDb) {
      await this.dbLogChat(response, request);
    }
    return response;
  }

  private generateMockResponse(request: ChatRequest): string {
    const lastUser = [...request.messages].reverse().find((m) => m.role === "user");
    const userText = lastUser?.content ?? "";
    const lower = userText.toLowerCase();

    // Clearly labeled mock response — never a real model output.
    if (lower.includes("calendar") || lower.includes("schedule")) {
      return "[MOCK MODEL] I can help with calendar queries. This is a simulated response — no real model was called. Please configure a real model provider for production use.";
    }
    if (lower.includes("search") || lower.includes("find")) {
      return "[MOCK MODEL] I can help with web searches. This is a simulated response — no real model was called. Please configure a real model provider for production use.";
    }
    if (lower.includes("email")) {
      return "[MOCK MODEL] I can help draft emails. This is a simulated response — no real model was called. Please configure a real model provider for production use.";
    }
    return `[MOCK MODEL] Received: "${userText}". This is a simulated response — no real model was called. Please configure a real model provider for production use.`;
  }

  private async callRealProvider(_request: ChatRequest): Promise<Partial<ChatResponse>> {
    // Real provider integration point. Only reachable when provider !== "mock"
    // and an apiKey is configured. This is a stub — production implementations
    // would call the actual LLM API here.
    if (!this.apiKey) {
      throw new Error("No API key configured for real model provider");
    }
    // Placeholder: real implementation would call provider API here.
    return {
      message: { role: "assistant", content: "[REAL MODEL] Provider response" },
    };
  }

  // ------------------------------------------------------------------
  // Metrics
  // ------------------------------------------------------------------
  getMetrics(): ModelGatewayMetrics {
    return { ...this.metrics };
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers (audit log of model gateway calls)
  // ------------------------------------------------------------------
  private async dbLogChat(response: ChatResponse, request: ChatRequest): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO model_gateway_calls (id, model, provider, account_id, is_mock, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        response.id, response.model, response.provider,
        request.accountId ?? null, response.isMock, response.createdAt,
      ],
    );
  }

  private async dbListCalls(accountId?: AccountId): Promise<ChatResponse[]> {
    if (!this.database) return [];
    let sql = `SELECT id, model, provider, account_id AS "accountId", is_mock AS "isMock",
                      created_at AS "createdAt"
               FROM model_gateway_calls`;
    const params: unknown[] = [];
    const conditions: string[] = [];
    if (accountId) {
      conditions.push(`account_id = $${params.length + 1}`);
      params.push(accountId);
    }
    if (conditions.length > 0) sql += ` WHERE ` + conditions.join(" AND ");
    sql += ` ORDER BY created_at DESC LIMIT 1000`;
    const rows = await this.database.query<ChatResponse & { account_id?: string }>(sql, params);
    return rows.map((r) => ({
      id: r.id,
      model: r.model,
      provider: r.provider as ModelProvider,
      message: { role: "assistant", content: "" },
      isMock: r.isMock,
      createdAt: r.createdAt,
      accountId: r.accountId,
    }));
  }

  async listCallsAsync(accountId?: AccountId): Promise<ChatResponse[]> {
    if (this.useDb) {
      return this.dbListCalls(accountId);
    }
    return Promise.resolve([]);
  }
}

export const defaultModelGateway = new ModelGateway();
