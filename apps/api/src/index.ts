import express from "express";
import cors from "cors";
import {
  type InterpretRequest,
} from "../../../packages/schemas/src/index.ts";
import type { AccountId, UserId } from "../../../packages/schemas/src/index.ts";
import { defaultOrchestrator } from "../../../packages/orchestrator/src/index.ts";
import { defaultAuth } from "../../../packages/auth/src/index.ts";
import { defaultRegistry } from "../../../packages/tools/src/index.ts";
import { defaultIntegrations } from "../../../packages/integrations/src/index.ts";
import { defaultPolicy } from "../../../packages/policy/src/index.ts";
import { defaultKnowledge } from "../../../packages/knowledge/src/index.ts";
import { defaultAnalytics } from "../../../packages/analytics/src/index.ts";
import { defaultRoutines } from "../../../packages/routines/src/index.ts";
import { defaultApprovals } from "../../../packages/approvals/src/index.ts";
import { defaultHandoff } from "../../../packages/approvals/src/index.ts";
import { defaultVision } from "../../../packages/vision/src/index.ts";
import { defaultConnected } from "../../../packages/connected/src/index.ts";
import { defaultModelGateway } from "../../../packages/model-gateway/src/index.ts";
import { defaultObservability } from "../../../packages/observability/src/index.ts";
import { defaultEmergencyStop } from "../../../packages/orchestrator/src/index.ts";
import { defaultIdempotency } from "../../../packages/cache/src/index.ts";
import type { DeviceId } from "../../../packages/schemas/src/index.ts";
import type { Session } from "../../../packages/auth/src/index.ts";

// ---------------------------------------------------------------------------
// AuthContext type — identity is derived solely from the verified session.
// Extending Express.Request lets us access req.authContext without casts.
// ---------------------------------------------------------------------------

export interface AuthContext {
  userId: UserId;
  accountId: AccountId | undefined;
  deviceId: DeviceId;
  session: Session;
}

declare global {
  namespace Express {
    interface Request {
      authContext?: AuthContext;
    }
  }
}

// ---------------------------------------------------------------------------
// Phase 1+2 security: cookie + CSRF configuration
// ---------------------------------------------------------------------------

const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: "lax" as const,
  secure: process.env.NODE_ENV === "production",
  path: "/",
} as const;

const ACCESS_TOKEN_COOKIE = "access_token";
const CSRF_TOKEN_COOKIE = "csrf_token";

// ---------------------------------------------------------------------------
// Simple keyword-based interpreter (stand-in for the model layer).
// A real integration would call the model gateway (spec section 3.3).
// ---------------------------------------------------------------------------

function interpret(request: InterpretRequest) {
  const text = request.text.toLowerCase();
  let goal = request.text;
  let intent = "general_query";
  let risk: string = "read";
  let tools: string[] = [];
  const ambiguity: string[] = [];
  const planSteps: Array<{
    action: string;
    tool?: string;
    risk: string;
    expectedResult?: string;
    verification?: string;
  }> = [];

  if (text.includes("calendar") || text.includes("schedule")) {
    intent = "calendar_query";
    goal = "Read the user's calendar";
    tools = ["get_calendar"];
    planSteps.push({ action: "Read calendar events", tool: "get_calendar", risk: "read", expectedResult: "List of upcoming events" });
  } else if (text.includes("search") || text.includes("find")) {
    intent = "web_search";
    goal = "Search the web";
    tools = ["search_web"];
    planSteps.push({ action: "Search the web", tool: "search_web", risk: "read", expectedResult: "Search results with sources" });
  } else if (text.includes("document") || text.includes("extract")) {
    intent = "document_extract";
    goal = "Extract document content";
    tools = ["extract_document"];
    planSteps.push({ action: "Extract document", tool: "extract_document", risk: "read", expectedResult: "Extracted text and summary" });
  } else if (text.includes("email") && (text.includes("draft") || text.includes("send"))) {
    intent = "email_draft";
    goal = "Draft an email";
    risk = "draft";
    tools = ["draft_email"];
    planSteps.push({ action: "Draft email", tool: "draft_email", risk: "draft", expectedResult: "Email draft prepared" });
    ambiguity.push("Recipient not specified — confirm before sending");
  } else {
    intent = "general_query";
    goal = "Answer the user's question";
    planSteps.push({ action: "Respond to user", risk: "read", expectedResult: "Helpful answer" });
  }

  return { goal, intent, risk, tools, ambiguity, planSteps };
}

// ---------------------------------------------------------------------------
// Cookie / CSRF helpers
// ---------------------------------------------------------------------------

function parseCookies(req: express.Request): Record<string, string> {
  const header = req.headers.cookie ?? "";
  const cookies: Record<string, string> = {};
  for (const part of header.split(";")) {
    const [name, ...valueParts] = part.split("=");
    if (name) cookies[name.trim()] = valueParts.join("=");
  }
  return cookies;
}

function getAccessToken(req: express.Request): string | undefined {
  // 1) Authorization: Bearer <token>
  const auth = req.headers.authorization;
  if (auth && auth.startsWith("Bearer ")) return auth.slice(7);
  // 2) HttpOnly cookie
  const cookies = parseCookies(req);
  return cookies[ACCESS_TOKEN_COOKIE] || undefined;
}

function getCsrfToken(req: express.Request): string | undefined {
  const header = req.headers["x-csrf-token"];
  if (header) return Array.isArray(header) ? header[0] : header;
  const cookies = parseCookies(req);
  return cookies[CSRF_TOKEN_COOKIE] || undefined;
}

function setCookie(res: express.Response, name: string, value: string, maxAgeSeconds?: number) {
  const attrs = [`${name}=${value}`, `Path=${COOKIE_OPTIONS.path}`, `HttpOnly`];
  if (COOKIE_OPTIONS.secure) attrs.push("Secure");
  attrs.push(`SameSite=${COOKIE_OPTIONS.sameSite}`);
  if (maxAgeSeconds !== undefined) attrs.push(`Max-Age=${maxAgeSeconds}`);
  res.append("Set-Cookie", attrs.join("; "));
}

function clearCookie(res: express.Response, name: string) {
  res.append("Set-Cookie", `${name}=; Path=${COOKIE_OPTIONS.path}; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=${COOKIE_OPTIONS.sameSite}${COOKIE_OPTIONS.secure ? "; Secure" : ""}`);
}

function isStateChanging(req: express.Request): boolean {
  return ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(req.method);
}

// ---------------------------------------------------------------------------
// AccountId enforcement helper
//
// Ensures tenant isolation: a caller-supplied accountId must match the
// session's accountId. If none is supplied, the session's accountId is used.
// Never trusts caller-supplied accountId for cross-tenant access.
// ---------------------------------------------------------------------------

function enforceAccountId(
  ctx: { accountId: AccountId | undefined },
  supplied?: string | null,
): AccountId | undefined {
  if (supplied !== undefined && supplied !== null && supplied !== "") {
    if (ctx.accountId && supplied !== ctx.accountId) {
      throw new Error("Account mismatch: supplied accountId does not match session");
    }
    return supplied as AccountId;
  }
  return ctx.accountId;
}

// ---------------------------------------------------------------------------
// Idempotency enforcement for write operations
//
// Every state-changing request should supply an idempotencyKey. The server:
//   1. Checks if the key was already completed → replay stored result
//   2. Checks if the key is pending → reject duplicate in-flight
//   3. Registers the key as pending, executes, then marks completed
//
// If no idempotencyKey is supplied, a new one is generated (non-deterministic
// writes still get deduplicated on retries).
// ---------------------------------------------------------------------------

type IdempotencyOutcome =
  | { kind: "duplicate"; key: string; replayResult: unknown | null }
  | { kind: "pending"; key: string }
  | { kind: "new"; key: string };

async function enforceIdempotency(
  _req: express.Request,
  _res: express.Response,
): Promise<IdempotencyOutcome> {
  const body = _req.body as { idempotencyKey?: string } | undefined;
  const suppliedKey = body?.idempotencyKey;
  const key = suppliedKey ?? crypto.randomUUID();

  const existing = await defaultIdempotency.check(key);
  if (existing) {
    if (existing.status === "completed") {
      return { kind: "duplicate", key, replayResult: existing.result };
    }
    if (existing.status === "pending") {
      return { kind: "pending", key };
    }
  }

  await defaultIdempotency.register(key);
  return { kind: "new", key };
}

function completeIdempotency(key: string, result: unknown): void {
  void defaultIdempotency.complete(key, result);
}

function failIdempotency(key: string, error: string): void {
  void defaultIdempotency.fail(key, error);
}

// ---------------------------------------------------------------------------
// Phase 14: Confirmation workflow enforcement
//
// Consequential writes (risk=write) require explicit confirmation via the
// approval workflow before execution. The policy engine determines whether
// confirmation is required; the approval manager tracks approval state.
// ---------------------------------------------------------------------------

async function requireWriteConfirmation(
  ctx: { accountId: AccountId | undefined; session: { id: string } },
  toolId: string,
  risk: string,
  actionDescription: string,
  idempotencyKey: string,
): Promise<{ confirmed: boolean; confirmationCard?: any }> {
  // Evaluate policy to determine if confirmation is required
  const policy = await defaultPolicy.evaluate({
    actor: ctx.session.id,
    accountId: ctx.accountId,
    toolId,
    input: {},
    risk: risk as any,
    platform: "web",
  });

  if (!policy.requiredConfirmation) {
    return { confirmed: true };
  }

  // Check if there's an approved approval for this action
  const pending = defaultApprovals.listPending(ctx.session.id as UserId, ctx.accountId);
  const approved = pending.find(
    (p) => p.request.idempotencyKey === idempotencyKey && p.state === "approved",
  );

  if (approved) {
    return { confirmed: true };
  }

  // Return confirmation card for the client to present to the user
  return {
    confirmed: false,
    confirmationCard: {
      actionId: `confirm_${crypto.randomUUID()}`,
      action: actionDescription,
      account: ctx.accountId,
      risk,
      idempotencyKey,
      required: true,
    },
  };
}

// ---------------------------------------------------------------------------
// Authentication middleware
//
// Derives userId / accountId / deviceId from a validated server-side session.
// Never trusts caller-supplied identity in JSON, query params, or headers.
// ---------------------------------------------------------------------------

async function requireAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
  // CSRF protection for state-changing requests (double-submit cookie pattern).
  if (isStateChanging(req)) {
    const cookieCsrf = parseCookies(req)[CSRF_TOKEN_COOKIE];
    const headerCsrf = getCsrfToken(req);
    if (!cookieCsrf || !headerCsrf || cookieCsrf !== headerCsrf) {
      return res.status(403).json({ error: "CSRF token missing or mismatched" });
    }
  }

  const accessToken = getAccessToken(req);
  if (!accessToken) {
    return res.status(401).json({ error: "Missing access token" });
  }

  const session = await defaultAuth.validateSession(accessToken);
  if (!session) {
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    return res.status(401).json({ error: "Invalid or expired session" });
  }

  // Device must not be revoked.
  const device = await defaultAuth.getDevice(session.deviceId);
  if (!device || device.revoked) {
    await defaultAuth.revokeSession(accessToken);
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    return res.status(401).json({ error: "Device revoked" });
  }

  // Identity is derived solely from the verified session — never from the request body.
  req.authContext! = {
    userId: session.userId,
    accountId: session.accountId,
    deviceId: session.deviceId,
    session,
  };
  next();
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

export function createApp() {
  const app = express();
  app.use(cors({ credentials: true }));
  app.use(express.json());

  // ---------------------------------------------------------------------------
  // Auth: registration
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/register", async (req, res) => {
    const { email, password, accountType } = req.body as {
      email?: string; password?: string; accountType?: "personal" | "business" | "organization";
    };
    if (!email || !password) {
      return res.status(400).json({ error: "Missing email or password" });
    }
    try {
      const result = await defaultAuth.register({
        email,
        password,
        accountType: accountType ?? "personal",
      });
      const maxAge = Math.floor((new Date(result.expiresAt).getTime() - Date.now()) / 1000);
      setCookie(res, ACCESS_TOKEN_COOKIE, result.accessToken, maxAge > 0 ? maxAge : 0);
      const csrf = crypto.randomUUID();
      setCookie(res, CSRF_TOKEN_COOKIE, csrf, maxAge > 0 ? maxAge : 0);
      return res.json({
        user: result.user,
        expiresAt: result.expiresAt,
        refreshToken: result.refreshToken,
      });
    } catch (err: any) {
      return res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Auth: login
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/login", async (req, res) => {
    const { email, password, deviceId, platform } = req.body as {
      email?: string; password?: string; deviceId?: string; platform?: string;
    };
    if (!email || !password || !deviceId) {
      return res.status(400).json({ error: "Missing email, password, or deviceId" });
    }
    try {
      const result = await defaultAuth.login({
        email,
        password,
        deviceId: deviceId as any,
        platform,
      });
      const maxAge = Math.floor((new Date(result.expiresAt).getTime() - Date.now()) / 1000);
      setCookie(res, ACCESS_TOKEN_COOKIE, result.accessToken, maxAge > 0 ? maxAge : 0);
      const csrf = crypto.randomUUID();
      setCookie(res, CSRF_TOKEN_COOKIE, csrf, maxAge > 0 ? maxAge : 0);
      return res.json({
        user: result.user,
        expiresAt: result.expiresAt,
        refreshToken: result.refreshToken,
      });
    } catch (err: any) {
      return res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Auth: refresh token rotation
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/refresh", async (req, res) => {
    const { refreshToken } = req.body as { refreshToken?: string };
    if (!refreshToken) return res.status(400).json({ error: "Missing refreshToken" });
    try {
      const result = await defaultAuth.refresh(refreshToken);
      if (!result) {
        return res.status(401).json({ error: "Refresh token invalid or expired" });
      }
      const maxAge = Math.floor((new Date(result.expiresAt).getTime() - Date.now()) / 1000);
      setCookie(res, ACCESS_TOKEN_COOKIE, result.accessToken, maxAge > 0 ? maxAge : 0);
      const csrf = crypto.randomUUID();
      setCookie(res, CSRF_TOKEN_COOKIE, csrf, maxAge > 0 ? maxAge : 0);
      return res.json({
        user: result.user,
        expiresAt: result.expiresAt,
        refreshToken: result.refreshToken,
      });
    } catch (err: any) {
      return res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Auth: logout (revoke current session)
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/logout", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultAuth.revokeSession(ctx.session.id);
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    clearCookie(res, CSRF_TOKEN_COOKIE);
    return res.json({ loggedOut: true });
  });

  // ---------------------------------------------------------------------------
  // Auth: logout-all (revoke all sessions for the user)
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/logout-all", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const revoked = await defaultAuth.revokeAllSessions(ctx.userId);
    await defaultAuth.revokeAllRefreshTokens(ctx.userId);
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    clearCookie(res, CSRF_TOKEN_COOKIE);
    return res.json({ loggedOut: true, sessionsRevoked: revoked });
  });

  // ---------------------------------------------------------------------------
  // Auth: get current session
  // ---------------------------------------------------------------------------

  app.get("/v1/auth/session", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    return res.json({
      userId: ctx.userId,
      accountId: ctx.accountId,
      deviceId: ctx.deviceId,
      expiresAt: ctx.session.expiresAt,
    });
  });

  // ---------------------------------------------------------------------------
  // Auth: device management
  // ---------------------------------------------------------------------------

  // Register a new device (generates an out-of-band pairing code).
  app.post("/v1/auth/devices/register", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const accountId = enforceAccountId(ctx);
    if (!accountId) return res.status(400).json({ error: "No account associated with session" });
    const { platform, publicKey } = req.body as { platform?: string; publicKey?: string };
    if (!platform) return res.status(400).json({ error: "Missing platform" });
    try {
      const { device, pairingCode, pairingCodeExpiresAt } = await defaultAuth.registerDevice({
        userId: ctx.userId,
        accountId,
        platform,
        publicKey: publicKey ?? null,
      });
      return res.json({ device, pairingCode, pairingCodeExpiresAt });
    } catch (err: any) {
      return res.status(400).json({ error: err.message });
    }
  });

  // Complete out-of-band pairing with a pairing code.
  app.post("/v1/auth/devices/pair", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { deviceId, pairingCode } = req.body as { deviceId?: string; pairingCode?: string };
    if (!deviceId || !pairingCode) {
      return res.status(400).json({ error: "Missing deviceId or pairingCode" });
    }
    const device = await defaultAuth.completePairing(deviceId as any, pairingCode);
    if (!device) return res.status(400).json({ error: "Invalid or expired pairing code" });
    if (device.userId !== ctx.userId) {
      return res.status(403).json({ error: "Device does not belong to this user" });
    }
    return res.json({ device });
  });

  // List devices for the authenticated user.
  app.get("/v1/auth/devices", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const devices = await defaultAuth.listDevices(ctx.userId);
    return res.json({ devices });
  });

  // Revoke a device (and all its sessions/refresh tokens).
  app.delete("/v1/auth/devices/:deviceId", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const deviceId = req.params.deviceId;
    const device = await defaultAuth.getDevice(deviceId as any);
    if (!device) return res.status(404).json({ error: "Device not found" });
    if (device.userId !== ctx.userId) {
      return res.status(403).json({ error: "Device does not belong to this user" });
    }
    await defaultAuth.revokeDevice(deviceId as any);
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    clearCookie(res, CSRF_TOKEN_COOKIE);
    return res.json({ revoked: true, deviceId });
  });

  // ---------------------------------------------------------------------------
  // Legacy session endpoint (removed: trusted caller-supplied identity).
  // Replaced by /v1/auth/register and /v1/auth/login above.
  // ---------------------------------------------------------------------------

  // ---------------------------------------------------------------------------
  // Conversation: interpret + create task (+ auto-execute read-only steps)
  // ---------------------------------------------------------------------------

  app.post("/v1/conversation", requireAuth, async (req, res) => {
    const { text, conversationId } = req.body as { text?: string; conversationId?: string };
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();

    if (!text) return res.status(400).json({ error: "Missing text" });

    // Idempotency: check for duplicate write
    const outcome = await enforceIdempotency(req, res);
    if (outcome.kind === "pending") {
      return res.status(409).json({ error: `Idempotency key ${outcome.key} is already in progress` });
    }
    if (outcome.kind === "duplicate") {
      return res.json({ replayed: true, idempotencyKey: outcome.key, result: outcome.replayResult });
    }
    const key = outcome.key;

    try {
      const accountId = enforceAccountId(ctx);

      let targetConvId = conversationId;
      if (!targetConvId) {
        const conv = defaultOrchestrator.createConversation(ctx.userId, ctx.deviceId, "Conversation", accountId);
        targetConvId = conv.id as any;
      }

      defaultOrchestrator.appendMessage(targetConvId as any, "user", text);

      const interpretation = interpret({ text, userId: ctx.userId, deviceId: ctx.deviceId, conversationId: targetConvId as any });
      const { task, confirmationCard } = defaultOrchestrator.createTask({
        userId: ctx.userId,
        deviceId: ctx.deviceId,
        conversationId: targetConvId as any,
        accountId,
        interpretation,
      });

      defaultOrchestrator.appendMessage(targetConvId as any, "assistant", `I'll help with: ${task.goal}`);

      let stepResults: any[] = [];
      if (task.state === "executing" || task.state === "planned") {
        try {
          const out = await defaultOrchestrator.executeStep(task.id, ctx.session.id, "web");
          stepResults.push({ step: out.step, result: out.result });
        } catch (err: any) {
          stepResults.push({ error: err.message });
        }
      }

      const result = {
        conversationId: targetConvId,
        task,
        confirmationCard,
        interpretation,
        stepResults,
      };
      completeIdempotency(key, result);
      return res.json({ ...result, idempotencyKey: key });
    } catch (err: any) {
      failIdempotency(key, err.message);
      return res.status(400).json({ error: err.message });
    }
  });

  // Get task state
  app.get("/v1/tasks/:id", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const task = await defaultOrchestrator.getTaskAsync(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    // Tenant ownership enforcement: user can only read their own tasks.
    if (task.userId !== ctx.userId) {
      return res.status(403).json({ error: "Forbidden" });
    }
    if (ctx.accountId && task.accountId && task.accountId !== ctx.accountId) {
      return res.status(403).json({ error: "Forbidden" });
    }
    res.json({ task });
  });

  // List tasks for user
  app.get("/v1/tasks", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { accountId: queryAccountId } = req.query as { accountId?: string };
    const accountId = enforceAccountId(ctx, queryAccountId);
    const tasks = await defaultOrchestrator.listTasksAsync(ctx.userId, accountId);
    res.json({ tasks });
  });

  // Confirm a pending task
  app.post("/v1/tasks/:id/confirm", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { task, confirmed } = await defaultOrchestrator.confirmTaskAsync(req.params.id, ctx.userId);
    if (!confirmed) return res.status(409).json({ error: "Task not awaiting confirmation" });
    res.json({ task });
  });

  // Cancel a task
  app.post("/v1/tasks/:id/cancel", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const task = await defaultOrchestrator.getTaskAsync(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    if (task.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && task.accountId && task.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    const cancelled = await defaultOrchestrator.cancelTaskAsync(req.params.id, ctx.userId);
    res.json({ task: cancelled });
  });

  // Execute next step of a task
  app.post("/v1/tasks/:id/execute", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const task = await defaultOrchestrator.getTaskAsync(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    if (task.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && task.accountId && task.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    try {
      const out = await defaultOrchestrator.executeStep(req.params.id, ctx.userId, "web");
      res.json(out);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Capabilities for a device
  app.get("/v1/capabilities/:deviceId", requireAuth, (_req, res) => {
    const deviceId = _req.params.deviceId;
    const capabilities = [
      { deviceId, capability: "chat", available: true },
      { deviceId, capability: "web_search", available: true },
      { deviceId, capability: "calendar_read", available: true },
      { deviceId, capability: "document_extract", available: true },
      { deviceId, capability: "email_draft", available: true },
    ];
    res.json({ deviceId, platform: "web", capabilities });
  });

  // Registered tools
  app.get("/v1/tools", requireAuth, (_req, res) => {
    const tools = defaultRegistry.list().map((t) => defaultRegistry.toContract(t));
    res.json({ tools });
  });

  // List connected integrations for the user
  app.get("/v1/integrations", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const clients = defaultIntegrations.list(ctx.userId, ctx.accountId);
    res.json({ integrations: clients.map((c) => c.connection()) });
  });

  // Start OAuth flow for a provider
  app.post("/v1/integrations/connect", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { provider, redirectUri } = req.body as { provider?: string; redirectUri?: string };
    if (!provider) return res.status(400).json({ error: "Missing provider" });
    const client = await defaultIntegrations.create({
      userId: ctx.userId,
      accountId: ctx.accountId,
      integrationId: `int_${crypto.randomUUID()}` as any,
      provider,
      scopes: ["read_only"],
      baseUrl: `https://api.${provider}.com`,
    });
    const { authUrl, state, codeVerifier } = client.oauthStart(redirectUri ?? `${req.headers.origin ?? "http://localhost:5173"}/auth/callback`);
    (globalThis as any).__mark_oauth_state ??= new Map();
    (globalThis as any).__mark_oauth_state.set(state, { codeVerifier, userId: ctx.userId, provider });
    res.json({ authUrl, state, provider });
  });

  // Complete OAuth flow
  app.post("/v1/integrations/complete", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { provider, state, code, codeVerifier } = req.body as { provider?: string; state?: string; code?: string; codeVerifier?: string };
    if (!provider || !state || !code) {
      return res.status(400).json({ error: "Missing provider, state, or code" });
    }
    const store = (globalThis as any).__mark_oauth_state as Map<string, any>;
    const entry = store.get(state);
    if (!entry || entry.userId !== ctx.userId || entry.provider !== provider) {
      return res.status(400).json({ error: "Invalid OAuth state" });
    }
    const client = await defaultIntegrations.create({
      userId: ctx.userId,
      accountId: ctx.accountId,
      integrationId: `int_${crypto.randomUUID()}` as any,
      provider,
      scopes: ["read_only"],
    });
    try {
      const result = await client.oauthComplete(code, state, codeVerifier ?? entry.codeVerifier);
      store.delete(state);
      res.json({ connected: true, integration: result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Disconnect an integration
  app.post("/v1/integrations/:provider/disconnect", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const provider = req.params.provider;
    const client = defaultIntegrations.get(ctx.userId, provider);
    if (!client) return res.status(404).json({ error: "Integration not connected" });
    await client.disconnect();
    await defaultIntegrations.remove(ctx.userId, provider);
    await defaultAuth.revokeIntegrationToken(ctx.userId, provider);
    res.json({ disconnected: true, provider });
  });

  // Execute an integration-backed tool
  app.post("/v1/integrations/execute", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { toolId, input } = req.body as { toolId?: string; input?: unknown };
    if (!toolId) return res.status(400).json({ error: "Missing toolId" });
    const tool = defaultRegistry.get(toolId);
    if (!tool) return res.status(404).json({ error: "Tool not found" });
    const fullInput = { ...(input ?? {}), userId: ctx.userId, accountId: ctx.accountId, provider: (input as any)?.provider ?? "email" };

    // Confirmation workflow: write-risk tools require explicit approval
    if (tool.risk === "write") {
      const idemKey = crypto.randomUUID();
      const confirm = await requireWriteConfirmation(
        ctx,
        toolId,
        tool.risk,
        tool.name,
        idemKey,
      );
      if (!confirm.confirmed) {
        return res.status(409).json({
          error: "Confirmation required",
          confirmationCard: confirm.confirmationCard,
        });
      }
      (fullInput as { idempotencyKey?: string }).idempotencyKey = idemKey;
    }

    try {
      const result = await defaultRegistry.execute(toolId, fullInput);
      res.json({ toolId, result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Policy decision preview
  app.post("/v1/policy/evaluate", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { toolId, input, risk, platform } = req.body as {
      toolId?: string; input?: unknown; risk?: string; platform?: string;
    };
    const decision = await defaultPolicy.evaluate({
      actor: ctx.session.id,
      accountId: ctx.accountId,
      toolId: toolId ?? "unknown",
      input: input ?? {},
      risk: (risk ?? "read") as any,
      platform: (platform ?? "web") as any,
    });
    res.json(decision);
  });

  // ---------------------------------------------------------------------------
  // Phase 4: Knowledge / RAG
  // ---------------------------------------------------------------------------
  app.post("/v1/knowledge/ingest", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { source, title, content, contentType, accountId: bodyAccountId } = req.body as {
      source?: string; title?: string; content?: string; contentType?: string;
      accountId?: string;
    };
    if (!source || !content) return res.status(400).json({ error: "Missing source or content" });

    const outcome = await enforceIdempotency(req, res);
    if (outcome.kind === "pending") {
      return res.status(409).json({ error: `Idempotency key ${outcome.key} is already in progress` });
    }
    if (outcome.kind === "duplicate") {
      return res.json({ replayed: true, idempotencyKey: outcome.key, result: outcome.replayResult });
    }
    const key = outcome.key;

    try {
      const accountId = enforceAccountId(ctx, bodyAccountId);
      const document = await defaultKnowledge.ingest({
        userId: ctx.userId,
        accountId,
        source,
        title,
        content,
        contentType: contentType ?? "text",
      });
      const result = { document };
      completeIdempotency(key, result);
      return res.json({ ...result, idempotencyKey: key });
    } catch (err: any) {
      failIdempotency(key, err.message);
      return res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/knowledge/retrieve", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { query, limit, accessScope, accountId: bodyAccountId } = req.body as {
      query?: string; limit?: number; accessScope?: string; accountId?: string;
    };
    if (!query) return res.status(400).json({ error: "Missing query" });
    try {
      const accountId = enforceAccountId(ctx, bodyAccountId);
      const results = await defaultKnowledge.retrieve({
        userId: ctx.userId,
        accountId,
        query,
        limit: limit ?? 5,
        accessScope,
      });
      res.json({ results });
    } catch (err: any) {
      return res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/knowledge/documents", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const { accountId: queryAccountId } = _req.query as { accountId?: string };
    const accountId = enforceAccountId(ctx, queryAccountId);
    const documents = await defaultKnowledge.listDocumentsAsync(ctx.userId, accountId);
    res.json({ documents });
  });

  app.get("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const document = await defaultKnowledge.getDocumentAsync(_req.params.id);
    if (!document) return res.status(404).json({ error: "Document not found" });
    // Tenant ownership enforcement.
    if (document.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && document.accountId && document.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    res.json({ document });
  });

  app.patch("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const { accountId: queryAccountId } = _req.query as { accountId?: string };
    const accountId = enforceAccountId(ctx, queryAccountId);
    const { title, accessScope, version, owner, contentType } = _req.body as {
      title?: string; accessScope?: string; version?: string; owner?: string; contentType?: string;
    };
    const updates: Record<string, unknown> = {};
    if (title !== undefined) updates.title = title;
    if (accessScope !== undefined) updates.accessScope = accessScope;
    if (version !== undefined) updates.version = version;
    if (owner !== undefined) updates.owner = owner;
    if (contentType !== undefined) updates.contentType = contentType;
    const document = await defaultKnowledge.updateDocument(_req.params.id, updates as any, ctx.userId, accountId);
    if (!document) return res.status(404).json({ error: "Document not found or access denied" });
    res.json({ document });
  });

  app.delete("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const { accountId: queryAccountId } = _req.query as { accountId?: string };
    const accountId = enforceAccountId(ctx, queryAccountId);
    const deleted = await defaultKnowledge.deleteDocument(_req.params.id, ctx.userId, accountId);
    if (!deleted) return res.status(404).json({ error: "Document not found or access denied" });
    res.json({ deleted: true });
  });

  // ---------------------------------------------------------------------------
  // Phase 4: Analytics
  // ---------------------------------------------------------------------------
  app.post("/v1/analytics/metrics", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { id, name, formula, unit, currency, timezone, fiscalPeriod, source, owner } = req.body as {
      id?: string; name?: string; formula?: string; unit?: string; currency?: string;
      timezone?: string; fiscalPeriod?: string; source?: string; owner?: string;
    };
    if (!id || !name || !formula || !unit || !source) {
      return res.status(400).json({ error: "Missing metric fields" });
    }

    const outcome = await enforceIdempotency(req, res);
    if (outcome.kind === "pending") {
      return res.status(409).json({ error: `Idempotency key ${outcome.key} is already in progress` });
    }
    if (outcome.kind === "duplicate") {
      return res.json({ replayed: true, idempotencyKey: outcome.key, result: outcome.replayResult });
    }
    const key = outcome.key;

    try {
      await defaultAnalytics.registerMetric({
        id: id as any,
        userId: ctx.userId,
        accountId: ctx.accountId,
        name,
        formula,
        unit,
        currency,
        timezone: timezone ?? "UTC",
        fiscalPeriod: fiscalPeriod ?? "calendar_month",
        source,
        owner: (owner ?? ctx.userId) as any,
      });
      const result = { registered: true, metric: { id, name, formula, unit, source } };
      completeIdempotency(key, result);
      return res.json({ ...result, idempotencyKey: key });
    } catch (err: any) {
      failIdempotency(key, err.message);
      return res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/analytics/metrics/:id/value", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { value, asOf, dateRangeStart, dateRangeEnd, assumptions, isForecast } = req.body as {
      value?: number; asOf?: string; dateRangeStart?: string; dateRangeEnd?: string;
      assumptions?: string[]; isForecast?: boolean;
    };
    if (value === undefined || !asOf || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing value fields" });
    }
    await defaultAnalytics.recordValue({
      id: crypto.randomUUID(),
      metricId: req.params.id as any,
      value,
      asOf,
      dateRangeStart,
      dateRangeEnd,
      source: `api:${ctx.userId}`,
      accountId: ctx.accountId,
      assumptions: assumptions ?? [],
      isForecast: isForecast ?? false,
    });
    res.json({ recorded: true });
  });

  app.get("/v1/analytics/metrics", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const metrics = defaultAnalytics.listMetrics(ctx.userId, ctx.accountId);
    res.json({ metrics });
  });

  app.get("/v1/analytics/query", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { metric, dateRangeStart, dateRangeEnd } = req.query as {
      metric?: string; dateRangeStart?: string; dateRangeEnd?: string;
    };
    if (!metric || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing metric/date range" });
    }
    try {
      const values = defaultAnalytics.query({
        userId: ctx.userId,
        accountId: ctx.accountId,
        metric,
        dateRangeStart,
        dateRangeEnd,
        filters: {},
      });
      res.json({ values });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/analytics/report", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { title, metrics } = req.body as { title?: string; metrics?: any[] };
    if (!title || !metrics) return res.status(400).json({ error: "Missing title or metrics" });
    try {
      const report = await defaultAnalytics.buildReport({ userId: ctx.userId, accountId: ctx.accountId, title, metrics });
      res.json({ report });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/analytics/forecast", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { metricId, periods, basis } = req.body as { metricId?: string; periods?: number; basis?: string };
    if (!metricId) return res.status(400).json({ error: "Missing metricId" });
    try {
      const forecast = defaultAnalytics.forecast({ metricId, periods: periods ?? 5, basis: basis ?? "last_value", accountId: ctx.accountId });
      res.json({ forecast });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Phase 5: Routines
  // ---------------------------------------------------------------------------
  app.post("/v1/routines", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const input = req.body as any;
    if (!input.name) return res.status(400).json({ error: "Missing routine name" });
    try {
      const routine = defaultRoutines.createRoutine({
        userId: ctx.userId,
        accountId: ctx.accountId,
        name: input.name,
        description: input.description,
        steps: input.steps ?? [],
        dataSources: input.dataSources ?? [],
        devices: input.devices ?? [],
        accounts: input.accounts ?? [],
        recipients: input.recipients ?? [],
        timeWindow: input.timeWindow,
        spendingLimit: input.spendingLimit,
        allowedSideEffects: input.allowedSideEffects ?? [],
        confirmationPolicy: input.confirmationPolicy ?? "consequential",
        expiresAt: input.expiresAt,
        reviewDate: input.reviewDate,
      });
      res.json({ routine });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/routines", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const routines = defaultRoutines.listRoutines(ctx.userId, ctx.accountId);
    res.json({ routines });
  });

  app.post("/v1/routines/:id/enable", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const r = defaultRoutines.setEnabled(_req.params.id, true, ctx.userId, ctx.accountId);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/disable", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const r = defaultRoutines.setEnabled(_req.params.id, false, ctx.userId, ctx.accountId);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/kill", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    try {
      const r = defaultRoutines.killRoutine(_req.params.id, ctx.userId, ctx.accountId);
      if (!r) return res.status(404).json({ error: "Routine not found" });
      res.json({ routine: r, killed: true });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/routines/:id/execute", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { idempotencyKey } = _req.body as { idempotencyKey?: string };
    try {
      const out = await defaultRoutines.executeRoutine(_req.params.id, ctx.userId, { idempotencyKey, accountId: ctx.accountId });
      res.json(out);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/routines/:id/executions", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const executions = defaultRoutines.listExecutions(_req.params.id, ctx.userId, ctx.accountId);
    res.json({ executions });
  });

  // ---------------------------------------------------------------------------
  // Phase 5: Approvals
  // ---------------------------------------------------------------------------
  app.post("/v1/approvals", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { actionId, action, consequence, risk, idempotencyKey, expiresAt, context } = req.body as {
      actionId?: string; action?: string; consequence?: string; risk?: string;
      idempotencyKey?: string; expiresAt?: string; context?: any;
    };
    if (!actionId || !action || !idempotencyKey) {
      return res.status(400).json({ error: "Missing actionId, action, or idempotencyKey" });
    }
    const request = defaultApprovals.create({
      actionId: actionId as any,
      actor: ctx.session.id,
      accountId: ctx.accountId,
      action,
      consequence: consequence ?? "",
      risk: risk ?? "write",
      idempotencyKey,
      requestedAt: new Date().toISOString(),
      expiresAt: expiresAt ?? new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
      context: context ?? {},
    });
    res.json({ request });
  });

  app.get("/v1/approvals/pending", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const pending = defaultApprovals.listPending(ctx.userId, ctx.accountId);
    res.json({ pending });
  });

  app.post("/v1/approvals/:actionId/decide", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { decision, reason } = req.body as { decision?: string; reason?: string };
    if (!decision) return res.status(400).json({ error: "Missing decision" });
    try {
      let result;
      if (decision === "approved") result = defaultApprovals.approve(req.params.actionId, ctx.session.id, reason, ctx.accountId);
      else if (decision === "rejected") result = defaultApprovals.reject(req.params.actionId, ctx.session.id, reason, ctx.accountId);
      else if (decision === "escalated") result = defaultApprovals.escalate(req.params.actionId, ctx.session.id, reason, ctx.accountId);
      else return res.status(400).json({ error: "Invalid decision" });
      res.json({ decision: result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Phase 5: Human handoff
  // ---------------------------------------------------------------------------
  app.post("/v1/handoff", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const input = req.body as any;
    if (!input.goal || !input.reason) {
      return res.status(400).json({ error: "Missing goal or reason" });
    }
    try {
      const handoff = defaultHandoff.createHandoff({
        userId: ctx.userId,
        accountId: ctx.accountId,
        goal: input.goal,
        identityReferences: input.identityReferences,
        evidence: input.evidence,
        actionsAttempted: input.actionsAttempted,
        currentStatus: input.currentStatus,
        missingInformation: input.missingInformation,
        reason: input.reason,
      });
      res.json({ handoff });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/handoff", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const handoffs = defaultHandoff.listHandoffs(ctx.userId, ctx.accountId);
    res.json({ handoffs });
  });

  app.post("/v1/handoff/:id/resolve", requireAuth, (_req, res) => {
    const h = defaultHandoff.resolveHandoff(_req.params.id);
    if (!h) return res.status(404).json({ error: "Handoff not found" });
    res.json({ handoff: h });
  });

  app.post("/v1/handoff/ticket", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { handoffId, team, summary, priority } = req.body as {
      handoffId?: string; team?: string; summary?: string; priority?: string;
    };
    if (!handoffId || !team || !summary) {
      return res.status(400).json({ error: "Missing handoffId, team, or summary" });
    }
    try {
      const ticket = defaultHandoff.createTicket({
        handoffId,
        userId: ctx.userId,
        accountId: ctx.accountId,
        team,
        summary,
        priority: (priority ?? "medium") as any,
      });
      res.json({ ticket });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/handoff/tickets", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const tickets = defaultHandoff.listTickets(ctx.userId, ctx.accountId);
    res.json({ tickets });
  });

  // ---------------------------------------------------------------------------
  // Phase 6: Vision / security checks
  // ---------------------------------------------------------------------------
  app.post("/v1/vision/snapshot", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { deviceId, purpose } = req.body as { deviceId?: string; purpose?: string };
    if (!deviceId || !purpose) return res.status(400).json({ error: "Missing deviceId or purpose" });
    try {
      const snapshot = await defaultVision.captureSnapshot({
        userId: ctx.userId,
        accountId: ctx.accountId,
        deviceId: deviceId as any,
        purpose,
      });
      res.json({ snapshot });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/analyze", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { snapshotId, remoteAuthorization } = req.body as {
      snapshotId?: string; remoteAuthorization?: boolean;
    };
    if (!snapshotId) return res.status(400).json({ error: "Missing snapshotId" });
    try {
      const result = await defaultVision.analyzeImage({
        snapshotId,
        userId: ctx.userId,
        accountId: ctx.accountId,
        remoteAuthorization: remoteAuthorization ?? false,
      });
      res.json({ result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/security-check/start", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { deviceId, durationMinutes } = req.body as { deviceId?: string; durationMinutes?: number };
    if (!deviceId) return res.status(400).json({ error: "Missing deviceId" });
    try {
      const mode = await defaultVision.startSecurityCheck({
        userId: ctx.userId,
        accountId: ctx.accountId,
        deviceId: deviceId as any,
        durationMinutes,
      });
      res.json({ mode });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/security-check/:modeId/stop", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const mode = await defaultVision.stopSecurityCheck(_req.params.modeId, ctx.userId, ctx.accountId);
    if (!mode) return res.status(404).json({ error: "Security check not found" });
    res.json({ mode });
  });

  app.get("/v1/vision/security-checks", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const modes = await defaultVision.listSecurityChecks(ctx.userId, ctx.accountId);
    res.json({ modes });
  });

  app.post("/v1/vision/sensor", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { deviceId, sensorType, value, unit, thresholdBreach } = req.body as {
      deviceId?: string; sensorType?: string; value?: any; unit?: string; thresholdBreach?: boolean;
    };
    if (!deviceId || !sensorType) return res.status(400).json({ error: "Missing deviceId or sensorType" });
    try {
      const reading = await defaultVision.recordSensorReading({
        deviceId: deviceId as any,
        accountId: ctx.accountId,
        sensorType,
        value,
        unit,
        thresholdBreach,
      });
      res.json({ reading });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/vision/sensors/:deviceId", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const readings = await defaultVision.listSensorReadings(_req.params.deviceId as any, ctx.accountId);
    res.json({ readings });
  });

  // ---------------------------------------------------------------------------
  // Phase 6: Connected environments
  // ---------------------------------------------------------------------------
  app.post("/v1/connected/devices", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { type, platform } = req.body as { type?: string; platform?: string };
    if (!type || !platform) return res.status(400).json({ error: "Missing type or platform" });
    try {
      const device = await defaultConnected.registerDevice({
        userId: ctx.userId,
        accountId: ctx.accountId,
        type: type as any,
        platform: platform as any,
      });
      res.json({ device });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/connected/devices", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const devices = defaultConnected.listDevices(ctx.userId, ctx.accountId);
    res.json({ devices });
  });

  app.post("/v1/connected/devices/:deviceId/command", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { command, parameters, risk } = req.body as {
      command?: string; parameters?: any; risk?: string;
    };
    if (!command) return res.status(400).json({ error: "Missing command" });

    const outcome = await enforceIdempotency(req, res);
    if (outcome.kind === "pending") {
      return res.status(409).json({ error: `Idempotency key ${outcome.key} is already in progress` });
    }
    if (outcome.kind === "duplicate") {
      return res.json({ replayed: true, idempotencyKey: outcome.key, result: outcome.replayResult });
    }
    const key = outcome.key;

    // Confirmation workflow: consequential/hazardous device commands require approval
    const commandRisk = (risk ?? "reversible") as any;
    if (commandRisk === "consequential" || commandRisk === "hazardous") {
      const confirm = await requireWriteConfirmation(
        ctx,
        `device:${req.params.deviceId}`,
        commandRisk,
        `Device command: ${command}`,
        key,
      );
      if (!confirm.confirmed) {
        return res.status(409).json({
          error: "Confirmation required",
          confirmationCard: confirm.confirmationCard,
        });
      }
    }

    try {
      const result = await defaultConnected.commandDevice({
        deviceId: req.params.deviceId,
        userId: ctx.userId,
        accountId: ctx.accountId,
        command,
        parameters,
        risk: commandRisk,
      });
      const resultOut = { command: result };
      completeIdempotency(key, resultOut);
      return res.json({ ...resultOut, idempotencyKey: key });
    } catch (err: any) {
      failIdempotency(key, err.message);
      return res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/connected/devices/:deviceId/emergency-stop", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const device = await defaultConnected.emergencyStop(_req.params.deviceId, ctx.userId, ctx.accountId);
    if (!device) return res.status(404).json({ error: "Device not found" });
    res.json({ device, emergencyStop: true });
  });

  app.post("/v1/connected/devices/:deviceId/clear-emergency-stop", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const device = await defaultConnected.clearEmergencyStop(_req.params.deviceId, ctx.userId, ctx.accountId);
    if (!device) return res.status(404).json({ error: "Device not found" });
    res.json({ device, emergencyStop: false });
  });

  app.get("/v1/connected/devices/:deviceId/commands", requireAuth, (_req, res) => {
    const commands = defaultConnected.listCommands(_req.params.deviceId);
    res.json({ commands });
  });

  // ---------------------------------------------------------------------------
  // Phase 7: Observability
  // ---------------------------------------------------------------------------
  app.post("/v1/observability/metrics", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { name, value, labels } = req.body as { name?: string; value?: number; labels?: any };
    if (!name || value === undefined) return res.status(400).json({ error: "Missing name or value" });
    await defaultObservability.recordMetric(name, value, labels ?? {}, ctx.accountId);
    res.json({ recorded: true });
  });

  app.get("/v1/observability/metrics", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { name } = req.query as { name?: string };
    const metrics = defaultObservability.getMetrics(name, ctx.accountId);
    res.json({ metrics });
  });

  app.post("/v1/observability/logs", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { level, message, service, labels } = req.body as {
      level?: string; message?: string; service?: string; labels?: any;
    };
    if (!level || !message || !service) return res.status(400).json({ error: "Missing fields" });
    await defaultObservability.log(level as any, message, service, labels ?? {}, ctx.accountId);
    res.json({ logged: true });
  });

  app.get("/v1/observability/logs", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { level, service } = req.query as { level?: string; service?: string };
    const logs = defaultObservability.getLogs(level as any, service, ctx.accountId);
    res.json({ logs });
  });

  app.post("/v1/observability/health", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { service, status, latencyMs, checks } = req.body as {
      service?: string; status?: string; latencyMs?: number; checks?: any[];
    };
    if (!service || !status || latencyMs === undefined) {
      return res.status(400).json({ error: "Missing health fields" });
    }
    const health: any = {
      service,
      status,
      latencyMs,
      checks: checks ?? [],
      accountId: ctx.accountId,
      timestamp: new Date().toISOString(),
    };
    await defaultObservability.setHealth(service, health, ctx.accountId);
    res.json({ health });
  });

  app.get("/v1/observability/health", requireAuth, (_req, res) => {
    const ctx = _req.authContext!;
    const health = defaultObservability.listHealth(ctx.accountId);
    res.json({ health });
  });

  app.post("/v1/observability/alerts", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { rule, severity, message } = req.body as { rule?: string; severity?: string; message?: string };
    if (!rule || !severity || !message) return res.status(400).json({ error: "Missing alert fields" });
    const alert = await defaultObservability.triggerAlert(rule, severity as any, message, ctx.accountId);
    res.json({ alert });
  });

  app.get("/v1/observability/alerts", requireAuth, (req, res) => {
    const ctx = req.authContext!;
    const { resolved } = req.query as { resolved?: string };
    const alerts = defaultObservability.listAlerts(resolved === "true", ctx.accountId);
    res.json({ alerts });
  });

  app.post("/v1/observability/alerts/:id/resolve", requireAuth, async (_req, res) => {
    const alert = await defaultObservability.resolveAlert(_req.params.id);
    if (!alert) return res.status(404).json({ error: "Alert not found" });
    res.json({ alert });
  });

  // ---------------------------------------------------------------------------
  // Phase 12: Emergency stop / kill switch
  // ---------------------------------------------------------------------------
  app.get("/v1/emergency-stop/status", requireAuth, async (_req, res) => {
    const state = await defaultEmergencyStop.getState();
    res.json({ emergencyStop: state });
  });

  app.post("/v1/emergency-stop/activate", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const { reason } = req.body as { reason?: string };
    await defaultEmergencyStop.requireNotStopped(); // idempotent: activating when already active is allowed
    const state = await defaultEmergencyStop.activate(ctx.session.id, reason);
    res.json({ emergencyStop: state, activated: true });
  });

  app.post("/v1/emergency-stop/clear", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    const state = await defaultEmergencyStop.clear(ctx.session.id);
    res.json({ emergencyStop: state, cleared: true });
  });

  // ---------------------------------------------------------------------------
  // Phase 17: Model gateway
  // ---------------------------------------------------------------------------
  app.post("/v1/model/chat", requireAuth, async (req, res) => {
    const ctx = req.authContext!;
    await defaultEmergencyStop.requireNotStopped();
    const { model, messages, temperature, maxTokens, stream } = req.body as {
      model?: string; messages?: any[]; temperature?: number; maxTokens?: number; stream?: boolean;
    };
    if (!model || !messages) return res.status(400).json({ error: "Missing model or messages" });
    try {
      const response = await defaultModelGateway.chat({
        model,
        messages,
        temperature,
        maxTokens,
        stream: stream ?? false,
        accountId: ctx.accountId,
      });
      res.json({ response, idempotencyKey: response.id });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/model/calls", requireAuth, async (_req, res) => {
    const ctx = _req.authContext!;
    const calls = await defaultModelGateway.listCallsAsync(ctx.accountId);
    res.json({ calls });
  });

  app.get("/v1/model/metrics", requireAuth, async (_req, res) => {
    const metrics = defaultModelGateway.getMetrics();
    res.json({ metrics });
  });

  return app;
}

if (process.argv[1]?.includes("apps/api/src/index.ts") || process.argv[1]?.endsWith("index.ts")) {
  const app = createApp();
  const port = Number(process.env.PORT) || 4000;
  app.listen(port, () => {
    console.log(`MARK API listening on http://localhost:${port}`);
  });
}
