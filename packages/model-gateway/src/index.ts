import { z } from "zod";
import type { AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";

// ---------------------------------------------------------------------------
// Model Gateway
// All provider requests stay server-side. The default remains MOCK until a
// real provider and its server-side API key are explicitly configured.
// ---------------------------------------------------------------------------

export const ModelProviderSchema = z.enum(["mock", "gemini", "openai", "anthropic", "local"]);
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
  accountId: z.string().uuid().optional(),
});
export type ChatRequest = z.infer<typeof ChatRequestSchema>;

export const ChatResponseSchema = z.object({
  id: z.string(),
  model: z.string(),
  provider: ModelProviderSchema,
  message: ChatMessageSchema,
  isMock: z.boolean(),
  createdAt: z.string().datetime(),
  accountId: z.string().uuid().optional(),
});
export type ChatResponse = z.infer<typeof ChatResponseSchema>;

export interface ModelGatewayOptions {
  provider?: ModelProvider;
  apiKey?: string;
  database?: Database;
  rateLimitPerMinute?: number;
  fetcher?: typeof fetch;
}

export interface ModelGatewayMetrics {
  requests: number;
  mockRequests: number;
  realRequests: number;
  rateLimited: number;
  errors: number;
}

interface GeminiResponse {
  candidates?: Array<{
    content?: { parts?: Array<{ text?: string }> };
    finishReason?: string;
  }>;
  error?: { message?: string; status?: string };
}

export class ModelGateway {
  private readonly provider: ModelProvider;
  private readonly apiKey: string | undefined;
  private readonly database: Database | undefined;
  private readonly rateLimitPerMinute: number;
  private readonly fetcher: typeof fetch;
  private readonly requestTimestamps = new Map<string, number[]>();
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
    this.fetcher = options.fetcher ?? fetch;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  private checkRateLimit(accountId?: AccountId): boolean {
    const key = accountId ?? "anonymous";
    const now = Date.now();
    const windowStart = now - 60000;
    const recent = (this.requestTimestamps.get(key) ?? []).filter((timestamp) => timestamp > windowStart);
    if (recent.length >= this.rateLimitPerMinute) return false;
    recent.push(now);
    this.requestTimestamps.set(key, recent);
    return true;
  }

  async chat(request: ChatRequest): Promise<ChatResponse> {
    this.metrics.requests++;
    if (!this.checkRateLimit(request.accountId as AccountId | undefined)) {
      this.metrics.rateLimited++;
      throw new Error("Rate limit exceeded for model gateway");
    }

    if (this.provider === "mock") {
      this.metrics.mockRequests++;
      const response: ChatResponse = {
        id: crypto.randomUUID(),
        model: request.model,
        provider: this.provider,
        message: { role: "assistant", content: this.generateMockResponse(request) },
        isMock: true,
        createdAt: new Date().toISOString(),
        accountId: request.accountId,
      };
      if (this.useDb) await this.dbLogChat(response, request);
      return response;
    }

    this.metrics.realRequests++;
    try {
      const realResponse = await this.callRealProvider(request);
      const response: ChatResponse = {
        id: crypto.randomUUID(),
        model: request.model,
        provider: this.provider,
        message: realResponse,
        isMock: false,
        createdAt: new Date().toISOString(),
        accountId: request.accountId,
      };
      if (this.useDb) await this.dbLogChat(response, request);
      return response;
    } catch (err) {
      this.metrics.errors++;
      throw new Error(`Real model provider failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private generateMockResponse(request: ChatRequest): string {
    const lastUser = [...request.messages].reverse().find((message) => message.role === "user");
    const userText = lastUser?.content ?? "";
    return `[MOCK MODEL] Received: "${userText}". This is a simulated response — no real model was called. Configure Gemini for real answers.`;
  }

  private async callRealProvider(request: ChatRequest): Promise<ChatMessage> {
    if (!this.apiKey) throw new Error("No API key configured for real model provider");
    if (this.provider !== "gemini") {
      throw new Error(`Provider ${this.provider} is not implemented yet`);
    }
    if (request.stream) throw new Error("Streaming is not supported by this gateway yet");

    const systemMessages = request.messages.filter((message) => message.role === "system");
    const contents = request.messages
      .filter((message) => message.role !== "system")
      .map((message) => ({
        role: message.role === "assistant" ? "model" : "user",
        parts: [{ text: message.role === "tool" ? `[Tool result]\n${message.content}` : message.content }],
      }));
    if (contents.length === 0) throw new Error("Gemini requests need at least one non-system message");

    const body: Record<string, unknown> = { contents };
    if (systemMessages.length > 0) {
      body.systemInstruction = { parts: systemMessages.map((message) => ({ text: message.content })) };
    }
    const generationConfig: Record<string, unknown> = {};
    if (request.temperature !== undefined) generationConfig.temperature = request.temperature;
    if (request.maxTokens !== undefined) generationConfig.maxOutputTokens = request.maxTokens;
    if (Object.keys(generationConfig).length > 0) body.generationConfig = generationConfig;

    const response = await this.fetcher(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(request.model)}:generateContent`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-goog-api-key": this.apiKey },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(30_000),
      },
    );

    let data: GeminiResponse;
    try {
      data = await response.json() as GeminiResponse;
    } catch {
      throw new Error(`Gemini returned an unreadable response (HTTP ${response.status})`);
    }
    if (!response.ok) {
      const detail = data.error?.message ?? data.error?.status ?? `HTTP ${response.status}`;
      throw new Error(`Gemini API request failed: ${detail}`);
    }
    const text = (data.candidates ?? [])
      .flatMap((candidate) => candidate.content?.parts ?? [])
      .map((part) => part.text ?? "")
      .join("")
      .trim();
    if (!text) throw new Error("Gemini returned no text content");
    return { role: "assistant", content: text };
  }

  getMetrics(): ModelGatewayMetrics {
    return { ...this.metrics };
  }

  private async dbLogChat(response: ChatResponse, request: ChatRequest): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO model_gateway_calls (id, model, provider, account_id, is_mock, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [response.id, response.model, response.provider, request.accountId ?? null, response.isMock, response.createdAt],
    );
  }

  private async dbListCalls(accountId?: AccountId): Promise<ChatResponse[]> {
    if (!this.database) return [];
    let sql = `SELECT id, model, provider, account_id AS "accountId", is_mock AS "isMock",
                      created_at AS "createdAt"
               FROM model_gateway_calls`;
    const params: unknown[] = [];
    if (accountId) {
      sql += ` WHERE account_id = $1`;
      params.push(accountId);
    }
    sql += ` ORDER BY created_at DESC LIMIT 1000`;
    const rows = await this.database.query<ChatResponse & { account_id?: string }>(sql, params);
    return rows.map((row) => ({
      id: row.id,
      model: row.model,
      provider: row.provider as ModelProvider,
      message: { role: "assistant", content: "" },
      isMock: row.isMock,
      createdAt: row.createdAt,
      accountId: row.accountId,
    }));
  }

  async listCallsAsync(accountId?: AccountId): Promise<ChatResponse[]> {
    if (this.useDb) return this.dbListCalls(accountId);
    return [];
  }
}

export const defaultModelGateway = new ModelGateway();
