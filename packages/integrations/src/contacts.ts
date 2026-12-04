import { z } from "zod";
import type { UserId, IntegrationId } from "../../schemas/src/index.ts";
import { IntegrationClient, type IntegrationClientOptions, type IntegrationCapabilityDef } from "./base.ts";

// ---------------------------------------------------------------------------
// Contacts integration (spec section 9)
// Read-only: get_contact
// Write: create/update contact (confirmation)
// ---------------------------------------------------------------------------

const GetContactInput = z.object({
  query: z.string().min(1),
  limit: z.number().int().min(1).max(20).default(10),
});

export class ContactsIntegration extends IntegrationClient {
  private contacts: Array<{ id: string; name: string; email: string; phone?: string }> = [
    { id: "c_1", name: "Sarah Chen", email: "sarah@example.com", phone: "+1-555-0101" },
    { id: "c_2", name: "David Park", email: "david@example.com", phone: "+1-555-0102" },
  ];

  constructor(opts: IntegrationClientOptions) {
    super(opts);
  }

  capabilities(): IntegrationCapabilityDef[] {
    return [
      { capability: "read", confirmationRule: "never", description: "Read contacts" },
      { capability: "write", confirmationRule: "always", description: "Create/update contacts" },
      { capability: "sync", confirmationRule: "never", description: "Sync contacts" },
    ];
  }

  oauthStart(redirectUri: string): { authUrl: string; state: string; codeVerifier: string } {
    const state = crypto.randomUUID();
    const verifier = crypto.randomUUID();
    const params = new URLSearchParams({ provider: this.provider, redirect_uri: redirectUri, state, code_challenge: verifier, code_challenge_method: "plain", scope: this.scopes.join(" ") });
    return { authUrl: `${this.baseUrl}/oauth/authorize?${params.toString()}`, state, codeVerifier: verifier };
  }

  async oauthComplete(_code: string, _state: string, _verifier: string) {
    const accessToken = `mock_contacts_${crypto.randomUUID()}`;
    this.setToken(accessToken, new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString());
    return { integrationId: this.id, accessToken, scopes: this.scopes, expiresAt: this.connectedAt };
  }

  isConnected(): boolean {
    return !!this.accessToken;
  }

  async disconnect(): Promise<void> {
    this.accessToken = undefined;
    this.connectedAt = undefined;
  }

  async request(path: string, init: RequestInit = {}): Promise<unknown> {
    if (!this.accessToken) throw new Error("Contacts integration not connected");
    if (path === "/me") return { provider: this.provider };
    if (path.startsWith("/contacts")) return { contacts: this.contacts };
    throw new Error(`Unknown contacts endpoint: ${path}`);
  }

  async getContact(input: unknown) {
    const { query, limit } = GetContactInput.parse(input);
    const q = query.toLowerCase();
    const matches = this.contacts.filter((c) => c.name.toLowerCase().includes(q) || c.email.toLowerCase().includes(q));
    return { query, contacts: matches.slice(0, limit), count: matches.length };
  }

  async createContact(input: { name: string; email: string; phone?: string }) {
    if (!this.accessToken) throw new Error("Contacts integration not connected");
    const contact = { id: `c_${this.contacts.length + 1}`, ...input };
    this.contacts.push(contact);
    return { id: contact.id, status: "created", contact };
  }
}
