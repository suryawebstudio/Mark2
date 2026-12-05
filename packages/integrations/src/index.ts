import type { UserId, IntegrationId, AccountId } from "../../schemas/src/index.ts";
import type { Database } from "../../database/src/index.ts";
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
  private readonly database: Database | undefined;
  // Durable OAuth state store (replaces in-memory global). Keyed by OAuth state parameter.
  private readonly oauthState = new Map<string, { codeVerifier: string; userId: string; provider: string }>();

  constructor(options: { database?: Database } = {}) {
    this.database = options.database;
  }

  private get useDb(): boolean {
    return this.database !== undefined;
  }

  // ------------------------------------------------------------------
  // PostgreSQL persistence helpers
  // ------------------------------------------------------------------

  private async dbRegisterConnection(conn: IntegrationConnection): Promise<void> {
    if (!this.database) return;
    await this.database.query(
      `INSERT INTO integration_connections (id, user_id, account_id, provider, scopes, connected_at, status, token_scope)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        conn.integrationId, conn.userId, conn.accountId ?? null, conn.provider,
        JSON.stringify(conn.scopes), conn.connectedAt, conn.status, conn.tokenScope,
      ],
    );
  }

  private async dbListConnections(userId: string, accountId?: AccountId): Promise<IntegrationConnection[]> {
    if (!this.database) return [];
    let sql = `SELECT id, user_id AS "userId", account_id AS "accountId", provider, scopes,
                     connected_at AS "connectedAt", status, token_scope AS "tokenScope"
               FROM integration_connections WHERE user_id = $1`;
    const params: unknown[] = [userId];
    if (accountId) {
      sql += ` AND account_id = $2`;
      params.push(accountId);
    }
    sql += ` ORDER BY connected_at DESC`;
    const rows = await this.database.query<IntegrationConnection & {
      id: string; user_id: string; account_id?: string; scopes: unknown;
    }>(sql, params);
    return rows.map((r) => ({
      integrationId: r.id as IntegrationId,
      userId: r.userId,
      accountId: r.accountId,
      provider: r.provider,
      scopes: typeof r.scopes === "string" ? JSON.parse(r.scopes) : r.scopes,
      connectedAt: r.connectedAt,
      status: r.status,
      tokenScope: r.tokenScope,
    }));
  }

  registerFactory(provider: string, factory: (opts: IntegrationClientOptions) => IntegrationClient): void {
    this.factories.set(provider, factory);
  }

  async create(opts: IntegrationClientOptions): Promise<IntegrationClient> {
    const factory = this.factories.get(opts.provider);
    if (!factory) throw new Error(`No integration factory for provider: ${opts.provider}`);
    const client = factory(opts);
    if (this.useDb) {
      // DB write must succeed; never return a client that isn't persisted.
      await this.dbRegisterConnection(client.connection());
    } else {
      const key = `${opts.userId}:${opts.provider}`;
      this.clients.set(key, client);
    }
    return client;
  }

  async createAsync(opts: IntegrationClientOptions): Promise<IntegrationClient> {
    const factory = this.factories.get(opts.provider);
    if (!factory) throw new Error(`No integration factory for provider: ${opts.provider}`);
    const client = factory(opts);
    if (this.useDb) {
      await this.dbRegisterConnection(client.connection());
    } else {
      const key = `${opts.userId}:${opts.provider}`;
      this.clients.set(key, client);
    }
    return client;
  }

  get(userId: UserId, provider: string): IntegrationClient | undefined {
    if (this.useDb) {
      return undefined;
    }
    return this.clients.get(`${userId}:${provider}`);
  }

  async getAsync(userId: UserId, provider: string): Promise<IntegrationClient | undefined> {
    if (this.useDb) {
      // DB mode: load all connections for user, find matching provider
      const all = await this.dbListConnections(userId);
      const conn = all.find((c) => c.provider === provider);
      if (!conn) return undefined;
      // Reconstruct client from connection (factory lookup)
      const factory = this.factories.get(provider);
      if (!factory) return undefined;
      const client = factory({
        userId: conn.userId,
        accountId: conn.accountId,
        integrationId: conn.integrationId,
        provider: conn.provider,
        scopes: conn.scopes,
      });
      return client;
    }
    return this.get(userId, provider);
  }

  list(userId: UserId, accountId?: AccountId): IntegrationClient[] {
    if (this.useDb) {
      return [];
    }
    return Array.from(this.clients.values()).filter((c) => {
      if (c.userId !== userId) return false;
      if (accountId && (!c.accountId || c.accountId !== accountId)) return false;
      return true;
    });
  }

  // ------------------------------------------------------------------
  // Durable OAuth state store (Phase 9)
  // ------------------------------------------------------------------

  /** Store OAuth state for later verification during callback. */
  setOAuthState(state: string, codeVerifier: string, userId: string, provider: string): void {
    this.oauthState.set(state, { codeVerifier, userId, provider });
  }

  /** Retrieve and delete OAuth state (one-time use). */
  getAndDeleteOAuthState(state: string): { codeVerifier: string; userId: string; provider: string } | undefined {
    const entry = this.oauthState.get(state);
    if (entry) this.oauthState.delete(state);
    return entry;
  }

  /** Check if an OAuth state exists (without consuming it). */
  hasOAuthState(state: string): boolean {
    return this.oauthState.has(state);
  }

  async listAsync(userId: UserId, accountId?: AccountId): Promise<IntegrationClient[]> {
    if (this.useDb) {
      const conns = await this.dbListConnections(userId, accountId);
      const clients: IntegrationClient[] = [];
      for (const conn of conns) {
        const factory = this.factories.get(conn.provider);
        if (!factory) continue;
        clients.push(factory({
          userId: conn.userId,
          accountId: conn.accountId,
          integrationId: conn.integrationId,
          provider: conn.provider,
          scopes: conn.scopes,
        }));
      }
      return clients;
    }
    return Promise.resolve(this.list(userId, accountId));
  }

  async remove(userId: UserId, provider: string): Promise<boolean> {
    if (this.useDb) {
      return this.removeAsync(userId, provider);
    }
    return this.clients.delete(`${userId}:${provider}`);
  }

  async removeAsync(userId: UserId, provider: string): Promise<boolean> {
    if (this.useDb) {
      // DB mode: load connections, find matching, delete via SQL
      const all = await this.dbListConnections(userId);
      const conn = all.find((c) => c.provider === provider);
      if (!conn) return false;
      if (this.database) {
        await this.database.query(
          `DELETE FROM integration_connections WHERE id = $1 AND user_id = $2`,
          [conn.integrationId, userId],
        );
      }
      return true;
    }
    return this.remove(userId, provider);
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
