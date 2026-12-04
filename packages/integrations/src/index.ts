import type {
  IntegrationId,
  UserId,
} from "../../schemas/src/index.ts";
import { IntegrationClient, type IntegrationClientOptions, type IntegrationConnection, type OAuthStartResult, type OAuthCompleteResult, type IntegrationCapability, type IntegrationCapabilityDef } from "./base.ts";
import { EmailIntegration } from "./email.ts";
import { CalendarIntegration } from "./calendar.ts";
import { ContactsIntegration } from "./contacts.ts";
import { FilesIntegration } from "./files.ts";
import { BrowserIntegration } from "./browser.ts";

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

export class IntegrationRegistry {
  private clients = new Map<string, IntegrationClient>();
  private factories = new Map<string, (opts: IntegrationClientOptions) => IntegrationClient>();

  registerFactory(provider: string, factory: (opts: IntegrationClientOptions) => IntegrationClient): void {
    this.factories.set(provider, factory);
  }

  create(opts: IntegrationClientOptions): IntegrationClient {
    const factory = this.factories.get(opts.provider);
    if (!factory) throw new Error(`No integration factory for provider: ${opts.provider}`);
    const client = factory(opts);
    this.clients.set(`${opts.userId}:${opts.provider}`, client);
    return client;
  }

  get(userId: UserId, provider: string): IntegrationClient | undefined {
    return this.clients.get(`${userId}:${provider}`);
  }

  list(userId: UserId): IntegrationClient[] {
    return Array.from(this.clients.values()).filter((c) => c.userId === userId);
  }

  remove(userId: UserId, provider: string): boolean {
    return this.clients.delete(`${userId}:${provider}`);
  }
}

export const defaultIntegrations = new IntegrationRegistry();

// Register built-in providers (spec section 9 families).
defaultIntegrations.registerFactory("email", (opts) => new EmailIntegration(opts));
defaultIntegrations.registerFactory("calendar", (opts) => new CalendarIntegration(opts));
defaultIntegrations.registerFactory("contacts", (opts) => new ContactsIntegration(opts));
defaultIntegrations.registerFactory("files", (opts) => new FilesIntegration(opts));
defaultIntegrations.registerFactory("browser", (opts) => new BrowserIntegration(opts));

export {
  IntegrationClient,
  type IntegrationClientOptions,
  type IntegrationConnection,
  type OAuthStartResult,
  type OAuthCompleteResult,
  type IntegrationCapability,
  type IntegrationCapabilityDef,
  EmailIntegration,
  CalendarIntegration,
  ContactsIntegration,
  FilesIntegration,
  BrowserIntegration,
};
