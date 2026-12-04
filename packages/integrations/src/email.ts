import { z } from "zod";
import type { UserId, IntegrationId } from "../../schemas/src/index.ts";
import { IntegrationClient, type IntegrationClientOptions, type IntegrationCapabilityDef, type ConfirmationRule } from "./base.ts";

// ---------------------------------------------------------------------------
// Email integration (spec section 9)
// Read-only: get_email, read_permitted_notification
// Draft: draft_email (confirmation before send)
// Write: send_email (always requires confirmation)
// ---------------------------------------------------------------------------

const GetEmailInput = z.object({
  folder: z.string().default("inbox"),
  limit: z.number().int().min(1).max(50).default(10),
  unreadOnly: z.boolean().default(false),
});

const DraftEmailInput = z.object({
  to: z.string().email(),
  cc: z.array(z.string().email()).optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
  replyTo: z.string().optional(),
});

const SendEmailInput = DraftEmailInput.extend({
  idempotencyKey: z.string().optional(),
});

export class EmailIntegration extends IntegrationClient {
  // In-memory mock store — replace with real IMAP/Gmail/Outlook provider.
  private outbox: Array<{ id: string; to: string; subject: string; status: string; sentAt?: string }> = [];

  constructor(opts: IntegrationClientOptions) {
    super(opts);
  }

  capabilities(): IntegrationCapabilityDef[] {
    return [
      { capability: "read", confirmationRule: "never", description: "Read inbox and notifications" },
      { capability: "draft", confirmationRule: "consequential", description: "Draft an email (confirm before send)" },
      { capability: "send", confirmationRule: "always", description: "Send an email (always requires confirmation)" },
      { capability: "sync", confirmationRule: "never", description: "Sync mail folders" },
    ];
  }

  oauthStart(redirectUri: string): { authUrl: string; state: string; codeVerifier: string } {
    const state = crypto.randomUUID();
    const verifier = crypto.randomUUID();
    const params = new URLSearchParams({
      provider: this.provider,
      redirect_uri: redirectUri,
      state,
      code_challenge: verifier,
      code_challenge_method: "plain",
      scope: this.scopes.join(" "),
    });
    return {
      authUrl: `${this.baseUrl}/oauth/authorize?${params.toString()}`,
      state,
      codeVerifier: verifier,
    };
  }

  async oauthComplete(_code: string, _state: string, _verifier: string) {
    // Mock: issue a token. Real flow exchanges code with provider token endpoint.
    const accessToken = `mock_email_${crypto.randomUUID()}`;
    this.setToken(accessToken, new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString());
    return {
      integrationId: this.id,
      accessToken,
      scopes: this.scopes,
      expiresAt: this.connectedAt,
    };
  }

  isConnected(): boolean {
    return !!this.accessToken;
  }

  async disconnect(): Promise<void> {
    this.accessToken = undefined;
    this.connectedAt = undefined;
  }

  async request(path: string, init: RequestInit = {}): Promise<unknown> {
    if (!this.accessToken) throw new Error("Email integration not connected");
    // Mock provider response
    if (path === "/me") {
      return { email: "user@example.com", provider: this.provider };
    }
    if (path.startsWith("/messages")) {
      const q = new URL(path, this.baseUrl).searchParams;
      const limit = Number(q.get("limit") ?? "10");
      return {
        messages: Array.from({ length: limit }, (_, i) => ({
          id: `msg_${i + 1}`,
          threadId: `thread_${i + 1}`,
          subject: `Mock email ${i + 1}`,
          from: "sender@example.com",
          to: "user@example.com",
          snippet: `This is mock email snippet ${i + 1}`,
          unread: i === 0,
          receivedAt: new Date(Date.now() - i * 3600000).toISOString(),
        })),
      };
    }
    throw new Error(`Unknown email endpoint: ${path}`);
  }

  // ------------------------------------------------------------------
  // Typed operations
  // ------------------------------------------------------------------

  async getEmail(input: unknown) {
    const { folder, limit, unreadOnly } = GetEmailInput.parse(input);
    const data = await this.request(`/messages?folder=${folder}&limit=${limit}`);
    let messages: unknown[] = (data as { messages?: unknown[] })?.messages ?? [];
    if (unreadOnly) messages = messages.filter((m) => (m as { unread?: boolean }).unread === true);
    return { folder, messages, count: messages.length, unreadOnly };
  }

  async draftEmail(input: unknown) {
    const { to, cc, subject, body, replyTo } = DraftEmailInput.parse(input);
    const draftId = `draft_${crypto.randomUUID()}`;
    return { draftId, status: "drafted", to, cc, subject, body, replyTo, createdAt: new Date().toISOString() };
  }

  async sendEmail(input: unknown) {
    const { to, cc, subject, body, replyTo, idempotencyKey } = SendEmailInput.parse(input);
    if (!this.accessToken) throw new Error("Email integration not connected");
    const key = idempotencyKey ?? `idem_${crypto.randomUUID()}`;
    // Idempotency: reject duplicate keys
    const dup = this.outbox.find((o) => o.id === key);
    if (dup) return { id: dup.id, status: "duplicate", to: dup.to, subject: dup.subject };
    const id = `sent_${crypto.randomUUID()}`;
    this.outbox.push({ id, to, subject, status: "sent", sentAt: new Date().toISOString() });
    return { id, status: "sent", to, cc, subject, body, replyTo, idempotencyKey: key, sentAt: new Date().toISOString() };
  }
}
