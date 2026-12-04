import type { UserId, IntegrationId, AccountId, ConfirmationRule } from "../../schemas/src/index.ts";

// ---------------------------------------------------------------------------
// Integration base contract (spec sections 3.6, 9, 10)
// ---------------------------------------------------------------------------

export interface IntegrationClientOptions {  userId: UserId;
  accountId?: AccountId;
  integrationId: IntegrationId;
  provider: string;
  scopes: string[];
  baseUrl?: string;
}

export interface IntegrationConnection {
  integrationId: IntegrationId;
  userId: UserId;
  accountId?: AccountId;
  provider: string;
  scopes: string[];
  connectedAt: string;
  status: "connected" | "disconnected" | "expired" | "error";
  tokenScope: string;
}

export interface OAuthStartResult {
  authUrl: string;
  state: string;
  codeVerifier: string;
}

export interface OAuthCompleteResult {
  integrationId: IntegrationId;
  accessToken: string;
  scopes: string[];
  expiresAt?: string;
}

export type IntegrationCapability =
  | "read"
  | "draft"
  | "write"
  | "send"
  | "sync"
  | "stream";

export interface IntegrationCapabilityDef {
  capability: IntegrationCapability;
  confirmationRule: ConfirmationRule;
  description: string;
}

export type { ConfirmationRule };

// ---------------------------------------------------------------------------
// Base integration client
// ---------------------------------------------------------------------------

export abstract class IntegrationClient {
  readonly id: IntegrationId;
  readonly userId: UserId;
  readonly accountId: AccountId | undefined;
  readonly provider: string;
  readonly scopes: string[];
  readonly baseUrl: string;
  protected accessToken: string | undefined;
  protected connectedAt: string | undefined;

  constructor(opts: IntegrationClientOptions) {
    this.id = opts.integrationId;
    this.userId = opts.userId;
    this.accountId = opts.accountId;
    this.provider = opts.provider;
    this.scopes = opts.scopes;
    this.baseUrl = opts.baseUrl ?? `https://api.${opts.provider}.com`;
  }

  abstract capabilities(): IntegrationCapabilityDef[];
  abstract oauthStart(redirectUri: string): OAuthStartResult;
  abstract oauthComplete(code: string, state: string, verifier: string): Promise<OAuthCompleteResult>;
  abstract isConnected(): boolean;
  abstract disconnect(): Promise<void>;

  abstract request(path: string, init?: RequestInit): Promise<unknown>;

  setToken(token: string, expiresAt?: string): void {
    this.accessToken = token;
    this.connectedAt = expiresAt ?? new Date().toISOString();
  }

  connection(): IntegrationConnection {
    return {
      integrationId: this.id,
      userId: this.userId,
      accountId: this.accountId,
      provider: this.provider,
      scopes: this.scopes,
      connectedAt: this.connectedAt ?? new Date().toISOString(),
      status: this.isConnected() ? "connected" : "disconnected",
      tokenScope: this.scopes.join(","),
    };
  }

  toContract() {
    return {
      id: this.id,
      userId: this.userId,
      accountId: this.accountId,
      provider: this.provider,
      scopes: this.scopes,
      connectedAt: this.connectedAt,
    };
  }
}
