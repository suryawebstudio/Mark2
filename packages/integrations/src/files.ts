import { z } from "zod";
import type { UserId, IntegrationId } from "../../schemas/src/index.ts";
import { IntegrationClient, type IntegrationClientOptions, type IntegrationCapabilityDef } from "./base.ts";

// ---------------------------------------------------------------------------
// Files / cloud storage integration (spec sections 9, 11)
// Read-only: get_file, read_file
// Write: create_draft, edit_file, delete_file (confirmation)
// ---------------------------------------------------------------------------

const GetFileInput = z.object({
  path: z.string().min(1),
});

const ReadFileInput = GetFileInput;

const CreateDraftInput = z.object({
  path: z.string().min(1),
  content: z.string(),
});

const EditFileInput = z.object({
  path: z.string().min(1),
  content: z.string(),
});

const DeleteFileInput = z.object({
  path: z.string().min(1),
});

export class FilesIntegration extends IntegrationClient {
  private files = new Map<string, { path: string; content: string; updatedAt: string }>();

  constructor(opts: IntegrationClientOptions) {
    super(opts);
    this.files.set("/README.md", { path: "/README.md", content: "# Mock file\n\nPlaceholder content.", updatedAt: new Date().toISOString() });
  }

  capabilities(): IntegrationCapabilityDef[] {
    return [
      { capability: "read", confirmationRule: "never", description: "Read files" },
      { capability: "write", confirmationRule: "always", description: "Create/edit/delete files" },
      { capability: "sync", confirmationRule: "never", description: "Sync cloud storage" },
    ];
  }

  oauthStart(redirectUri: string): { authUrl: string; state: string; codeVerifier: string } {
    const state = crypto.randomUUID();
    const verifier = crypto.randomUUID();
    const params = new URLSearchParams({ provider: this.provider, redirect_uri: redirectUri, state, code_challenge: verifier, code_challenge_method: "plain", scope: this.scopes.join(" ") });
    return { authUrl: `${this.baseUrl}/oauth/authorize?${params.toString()}`, state, codeVerifier: verifier };
  }

  async oauthComplete(_code: string, _state: string, _verifier: string) {
    const accessToken = `mock_files_${crypto.randomUUID()}`;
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
    if (!this.accessToken) throw new Error("Files integration not connected");
    if (path === "/me") return { provider: this.provider, root: "/" };
    if (path.startsWith("/files")) {
      const filePath = new URL(path, this.baseUrl).searchParams.get("path") ?? "/";
      const file = this.files.get(filePath);
      if (!file) throw new Error(`File not found: ${filePath}`);
      return file;
    }
    throw new Error(`Unknown files endpoint: ${path}`);
  }

  async getFile(input: unknown) {
    const { path } = GetFileInput.parse(input);
    const file = this.files.get(path);
    if (!file) throw new Error(`File not found: ${path}`);
    return file;
  }

  async readFile(input: unknown) {
    const { path } = ReadFileInput.parse(input);
    return this.getFile(input);
  }

  async createDraft(input: unknown) {
    const { path, content } = CreateDraftInput.parse(input);
    if (this.files.has(path)) throw new Error(`File already exists: ${path}`);
    this.files.set(path, { path, content, updatedAt: new Date().toISOString() });
    return { path, status: "draft_created", updatedAt: new Date().toISOString() };
  }

  async editFile(input: unknown) {
    const { path, content } = EditFileInput.parse(input);
    if (!this.files.has(path)) throw new Error(`File not found: ${path}`);
    this.files.set(path, { path, content, updatedAt: new Date().toISOString() });
    return { path, status: "edited", updatedAt: new Date().toISOString() };
  }

  async deleteFile(input: unknown) {
    const { path } = DeleteFileInput.parse(input);
    if (!this.files.has(path)) throw new Error(`File not found: ${path}`);
    this.files.delete(path);
    return { path, status: "deleted" };
  }
}
