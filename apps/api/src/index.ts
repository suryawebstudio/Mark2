import express from "express";
import cors from "cors";
import {
  Contracts,
  nowIso,
  type InterpretRequest,
} from "../../../packages/schemas/src/index.ts";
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
import { defaultObservability } from "../../../packages/observability/src/index.ts";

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
  (req as any).authContext = {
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
    const ctx = (req as any).authContext;
    await defaultAuth.revokeSession(ctx.session.id);
    clearCookie(res, ACCESS_TOKEN_COOKIE);
    clearCookie(res, CSRF_TOKEN_COOKIE);
    return res.json({ loggedOut: true });
  });

  // ---------------------------------------------------------------------------
  // Auth: logout-all (revoke all sessions for the user)
  // ---------------------------------------------------------------------------

  app.post("/v1/auth/logout-all", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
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
    const ctx = (req as any).authContext;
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
  app.post("/v1/auth/devices/register", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { platform, publicKey } = req.body as { platform?: string; publicKey?: string };
    if (!platform) return res.status(400).json({ error: "Missing platform" });
    try {
      const { device, pairingCode, pairingCodeExpiresAt } = defaultAuth.registerDevice({
        userId: ctx.userId,
        accountId: ctx.accountId,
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
    const ctx = (req as any).authContext;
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
    const ctx = (req as any).authContext;
    const devices = await defaultAuth.listDevices(ctx.userId);
    return res.json({ devices });
  });

  // Revoke a device (and all its sessions/refresh tokens).
  app.delete("/v1/auth/devices/:deviceId", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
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
    const ctx = (req as any).authContext;

    if (!text) return res.status(400).json({ error: "Missing text" });

    let targetConvId = conversationId;
    if (!targetConvId) {
      const conv = defaultOrchestrator.createConversation(ctx.userId as any, ctx.deviceId as any, "Conversation", ctx.accountId);
      targetConvId = conv.id as any;
    }

    defaultOrchestrator.appendMessage(targetConvId as any, "user", text);

    const interpretation = interpret({ text, userId: ctx.userId as any, deviceId: ctx.deviceId as any, conversationId: targetConvId as any });
    const { task, confirmationCard } = defaultOrchestrator.createTask({
      userId: ctx.userId as any,
      deviceId: ctx.deviceId as any,
      conversationId: targetConvId as any,
      accountId: ctx.accountId,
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

    res.json({
      conversationId: targetConvId,
      task,
      confirmationCard,
      interpretation,
      stepResults,
    });
  });

  // Get task state
  app.get("/v1/tasks/:id", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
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
    const ctx = (req as any).authContext;
    const { accountId } = req.query as { accountId?: string };
    const tasks = await defaultOrchestrator.listTasksAsync(ctx.userId as any, accountId ?? ctx.accountId);
    res.json({ tasks });
  });

  // Confirm a pending task
  app.post("/v1/tasks/:id/confirm", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { task, confirmed } = await defaultOrchestrator.confirmTaskAsync(req.params.id, ctx.userId as any);
    if (!confirmed) return res.status(409).json({ error: "Task not awaiting confirmation" });
    res.json({ task });
  });

  // Cancel a task
  app.post("/v1/tasks/:id/cancel", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const task = await defaultOrchestrator.getTaskAsync(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    if (task.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && task.accountId && task.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    const cancelled = await defaultOrchestrator.cancelTaskAsync(req.params.id, ctx.userId as any);
    res.json({ task: cancelled });
  });

  // Execute next step of a task
  app.post("/v1/tasks/:id/execute", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const task = await defaultOrchestrator.getTaskAsync(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    if (task.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && task.accountId && task.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    try {
      const out = await defaultOrchestrator.executeStep(req.params.id, ctx.userId as any, "web");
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
    const ctx = (req as any).authContext;
    const clients = defaultIntegrations.list(ctx.userId as any, ctx.accountId as any);
    res.json({ integrations: clients.map((c) => c.connection()) });
  });

  // Start OAuth flow for a provider
  app.post("/v1/integrations/connect", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { provider, redirectUri } = req.body as { provider?: string; redirectUri?: string };
    if (!provider) return res.status(400).json({ error: "Missing provider" });
    const client = defaultIntegrations.create({
      userId: ctx.userId as any,
      accountId: ctx.accountId as any,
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
    const ctx = (req as any).authContext;
    const { provider, state, code, codeVerifier } = req.body as { provider?: string; state?: string; code?: string; codeVerifier?: string };
    if (!provider || !state || !code) {
      return res.status(400).json({ error: "Missing provider, state, or code" });
    }
    const store = (globalThis as any).__mark_oauth_state as Map<string, any>;
    const entry = store.get(state);
    if (!entry || entry.userId !== ctx.userId || entry.provider !== provider) {
      return res.status(400).json({ error: "Invalid OAuth state" });
    }
    const client = defaultIntegrations.create({
      userId: ctx.userId as any,
      accountId: ctx.accountId as any,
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
    const ctx = (req as any).authContext;
    const provider = req.params.provider;
    const client = defaultIntegrations.get(ctx.userId as any, provider);
    if (!client) return res.status(404).json({ error: "Integration not connected" });
    await client.disconnect();
    defaultIntegrations.remove(ctx.userId as any, provider);
    await defaultAuth.revokeIntegrationToken(ctx.userId as any, provider);
    res.json({ disconnected: true, provider });
  });

  // Execute an integration-backed tool
  app.post("/v1/integrations/execute", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { toolId, input } = req.body as { toolId?: string; input?: unknown };
    if (!toolId) return res.status(400).json({ error: "Missing toolId" });
    const tool = defaultRegistry.get(toolId);
    if (!tool) return res.status(404).json({ error: "Tool not found" });
    const fullInput = { ...(input ?? {}), userId: ctx.userId, provider: (input as any)?.provider ?? "email" };
    try {
      const result = await defaultRegistry.execute(toolId, fullInput);
      res.json({ toolId, result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Policy decision preview
  app.post("/v1/policy/evaluate", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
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
    const ctx = (req as any).authContext;
    const { source, title, content, contentType, accountId } = req.body as {
      source?: string; title?: string; content?: string; contentType?: string;
      accountId?: string;
    };
    if (!source || !content) return res.status(400).json({ error: "Missing source or content" });
    try {
      const document = await defaultKnowledge.ingest({
        userId: ctx.userId as any,
        accountId: accountId ?? ctx.accountId,
        source,
        title,
        content,
        contentType: contentType ?? "text",
      });
      res.json({ document });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/knowledge/retrieve", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { query, limit, accessScope, accountId } = req.body as {
      query?: string; limit?: number; accessScope?: string; accountId?: string;
    };
    if (!query) return res.status(400).json({ error: "Missing query" });
    try {
      const results = await defaultKnowledge.retrieve({
        userId: ctx.userId as any,
        accountId: accountId ?? ctx.accountId,
        query,
        limit: limit ?? 5,
        accessScope,
      });
      res.json({ results });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/knowledge/documents", requireAuth, async (_req, res) => {
    const ctx = (_req as any).authContext;
    const { accountId } = _req.query as { accountId?: string };
    const documents = await defaultKnowledge.listDocumentsAsync(ctx.userId as any, accountId ?? ctx.accountId);
    res.json({ documents });
  });

  app.get("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = (_req as any).authContext;
    const document = await defaultKnowledge.getDocumentAsync(_req.params.id);
    if (!document) return res.status(404).json({ error: "Document not found" });
    // Tenant ownership enforcement.
    if (document.userId !== ctx.userId) return res.status(403).json({ error: "Forbidden" });
    if (ctx.accountId && document.accountId && document.accountId !== ctx.accountId) return res.status(403).json({ error: "Forbidden" });
    res.json({ document });
  });

  app.patch("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = (_req as any).authContext;
    const { accountId } = _req.query as { accountId?: string };
    const { title, accessScope, version, owner, contentType } = _req.body as {
      title?: string; accessScope?: string; version?: string; owner?: string; contentType?: string;
    };
    const updates: Record<string, unknown> = {};
    if (title !== undefined) updates.title = title;
    if (accessScope !== undefined) updates.accessScope = accessScope;
    if (version !== undefined) updates.version = version;
    if (owner !== undefined) updates.owner = owner;
    if (contentType !== undefined) updates.contentType = contentType;
    const document = await defaultKnowledge.updateDocument(_req.params.id, updates as any, ctx.userId as any, accountId ?? ctx.accountId);
    if (!document) return res.status(404).json({ error: "Document not found or access denied" });
    res.json({ document });
  });

  app.delete("/v1/knowledge/documents/:id", requireAuth, async (_req, res) => {
    const ctx = (_req as any).authContext;
    const { accountId } = _req.query as { accountId?: string };
    const deleted = await defaultKnowledge.deleteDocument(_req.params.id, ctx.userId as any, accountId ?? ctx.accountId);
    if (!deleted) return res.status(404).json({ error: "Document not found or access denied" });
    res.json({ deleted: true });
  });

  // ---------------------------------------------------------------------------
  // Phase 4: Analytics
  // ---------------------------------------------------------------------------
  app.post("/v1/analytics/metrics", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { id, name, formula, unit, currency, timezone, fiscalPeriod, source, owner } = req.body as {
      id?: string; name?: string; formula?: string; unit?: string; currency?: string;
      timezone?: string; fiscalPeriod?: string; source?: string; owner?: string;
    };
    if (!id || !name || !formula || !unit || !source) {
      return res.status(400).json({ error: "Missing metric fields" });
    }
    defaultAnalytics.registerMetric({
      id: id as any,
      userId: ctx.userId as any,
      name,
      formula,
      unit,
      currency,
      timezone: timezone ?? "UTC",
      fiscalPeriod: fiscalPeriod ?? "calendar_month",
      source,
      owner: (owner ?? ctx.userId) as any,
    });
    res.json({ registered: true, metric: { id, name, formula, unit, source } });
  });

  app.post("/v1/analytics/metrics/:id/value", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { value, asOf, dateRangeStart, dateRangeEnd, assumptions, isForecast } = req.body as {
      value?: number; asOf?: string; dateRangeStart?: string; dateRangeEnd?: string;
      assumptions?: string[]; isForecast?: boolean;
    };
    if (value === undefined || !asOf || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing value fields" });
    }
    defaultAnalytics.recordValue({
      id: crypto.randomUUID(),
      metricId: req.params.id as any,
      value,
      asOf,
      dateRangeStart,
      dateRangeEnd,
      source: `api:${ctx.userId}`,
      assumptions: assumptions ?? [],
      isForecast: isForecast ?? false,
    });
    res.json({ recorded: true });
  });

  app.get("/v1/analytics/metrics", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const metrics = defaultAnalytics.listMetrics(ctx.userId as any);
    res.json({ metrics });
  });

  app.get("/v1/analytics/query", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { metric, dateRangeStart, dateRangeEnd } = req.query as {
      metric?: string; dateRangeStart?: string; dateRangeEnd?: string;
    };
    if (!metric || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing metric/date range" });
    }
    try {
      const values = defaultAnalytics.query({
        userId: ctx.userId as any,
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

  app.post("/v1/analytics/report", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { title, metrics } = req.body as { title?: string; metrics?: any[] };
    if (!title || !metrics) return res.status(400).json({ error: "Missing title or metrics" });
    try {
      const report = defaultAnalytics.buildReport({ userId: ctx.userId as any, title, metrics });
      res.json({ report });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/analytics/forecast", requireAuth, (req, res) => {
    const { metricId, periods, basis } = req.body as { metricId?: string; periods?: number; basis?: string };
    if (!metricId) return res.status(400).json({ error: "Missing metricId" });
    try {
      const forecast = defaultAnalytics.forecast({ metricId, periods: periods ?? 5, basis: basis ?? "last_value" });
      res.json({ forecast });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // ---------------------------------------------------------------------------
  // Phase 5: Routines
  // ---------------------------------------------------------------------------
  app.post("/v1/routines", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const input = req.body as any;
    if (!input.name) return res.status(400).json({ error: "Missing routine name" });
    try {
      const routine = defaultRoutines.createRoutine({
        userId: ctx.userId as any,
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
    const ctx = (_req as any).authContext;
    const routines = defaultRoutines.listRoutines(ctx.userId as any);
    res.json({ routines });
  });

  app.post("/v1/routines/:id/enable", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const r = defaultRoutines.setEnabled(_req.params.id, true);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/disable", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const r = defaultRoutines.setEnabled(_req.params.id, false);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/kill", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    try {
      const r = defaultRoutines.killRoutine(_req.params.id);
      if (!r) return res.status(404).json({ error: "Routine not found" });
      res.json({ routine: r, killed: true });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/routines/:id/execute", requireAuth, async (_req, res) => {
    const ctx = (_req as any).authContext;
    const { idempotencyKey } = _req.body as { idempotencyKey?: string };
    try {
      const out = await defaultRoutines.executeRoutine(_req.params.id, ctx.userId as any, { idempotencyKey });
      res.json(out);
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/routines/:id/executions", requireAuth, (_req, res) => {
    const executions = defaultRoutines.listExecutions(_req.params.id);
    res.json({ executions });
  });

  // ---------------------------------------------------------------------------
  // Phase 5: Approvals
  // ---------------------------------------------------------------------------
  app.post("/v1/approvals", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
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
    const pending = defaultApprovals.listPending();
    res.json({ pending });
  });

  app.post("/v1/approvals/:actionId/decide", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { decision, reason } = req.body as { decision?: string; reason?: string };
    if (!decision) return res.status(400).json({ error: "Missing decision" });
    try {
      let result;
      if (decision === "approved") result = defaultApprovals.approve(req.params.actionId, ctx.session.id, reason);
      else if (decision === "rejected") result = defaultApprovals.reject(req.params.actionId, ctx.session.id, reason);
      else if (decision === "escalated") result = defaultApprovals.escalate(req.params.actionId, ctx.session.id, reason);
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
    const ctx = (req as any).authContext;
    const input = req.body as any;
    if (!input.goal || !input.reason) {
      return res.status(400).json({ error: "Missing goal or reason" });
    }
    try {
      const handoff = defaultHandoff.createHandoff({
        userId: ctx.userId as any,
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
    const ctx = (_req as any).authContext;
    const handoffs = defaultHandoff.listHandoffs(ctx.userId as any);
    res.json({ handoffs });
  });

  app.post("/v1/handoff/:id/resolve", requireAuth, (_req, res) => {
    const h = defaultHandoff.resolveHandoff(_req.params.id);
    if (!h) return res.status(404).json({ error: "Handoff not found" });
    res.json({ handoff: h });
  });

  app.post("/v1/handoff/ticket", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { handoffId, team, summary, priority } = req.body as {
      handoffId?: string; team?: string; summary?: string; priority?: string;
    };
    if (!handoffId || !team || !summary) {
      return res.status(400).json({ error: "Missing handoffId, team, or summary" });
    }
    try {
      const ticket = defaultHandoff.createTicket({
        handoffId,
        userId: ctx.userId as any,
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
    const ctx = (_req as any).authContext;
    const tickets = defaultHandoff.listTickets(ctx.userId as any);
    res.json({ tickets });
  });

  // ---------------------------------------------------------------------------
  // Phase 6: Vision / security checks
  // ---------------------------------------------------------------------------
  app.post("/v1/vision/snapshot", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { deviceId, purpose } = req.body as { deviceId?: string; purpose?: string };
    if (!deviceId || !purpose) return res.status(400).json({ error: "Missing deviceId or purpose" });
    try {
      const snapshot = await defaultVision.captureSnapshot({
        userId: ctx.userId as any,
        deviceId: deviceId as any,
        purpose,
      });
      res.json({ snapshot });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/analyze", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { snapshotId, remoteAuthorization } = req.body as {
      snapshotId?: string; remoteAuthorization?: boolean;
    };
    if (!snapshotId) return res.status(400).json({ error: "Missing snapshotId" });
    try {
      const result = await defaultVision.analyzeImage({
        snapshotId,
        userId: ctx.userId as any,
        remoteAuthorization: remoteAuthorization ?? false,
      });
      res.json({ result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/security-check/start", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { deviceId, durationMinutes } = req.body as { deviceId?: string; durationMinutes?: number };
    if (!deviceId) return res.status(400).json({ error: "Missing deviceId" });
    try {
      const mode = defaultVision.startSecurityCheck({
        userId: ctx.userId as any,
        deviceId: deviceId as any,
        durationMinutes,
      });
      res.json({ mode });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/security-check/:modeId/stop", requireAuth, (_req, res) => {
    const mode = defaultVision.stopSecurityCheck(_req.params.modeId);
    if (!mode) return res.status(404).json({ error: "Security check not found" });
    res.json({ mode });
  });

  app.get("/v1/vision/security-checks", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const modes = defaultVision.listSecurityChecks(ctx.userId as any);
    res.json({ modes });
  });

  app.post("/v1/vision/sensor", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { deviceId, sensorType, value, unit, thresholdBreach } = req.body as {
      deviceId?: string; sensorType?: string; value?: any; unit?: string; thresholdBreach?: boolean;
    };
    if (!deviceId || !sensorType) return res.status(400).json({ error: "Missing deviceId or sensorType" });
    try {
      const reading = defaultVision.recordSensorReading({
        deviceId: deviceId as any,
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

  app.get("/v1/vision/sensors/:deviceId", requireAuth, (_req, res) => {
    const readings = defaultVision.listSensorReadings(_req.params.deviceId as any);
    res.json({ readings });
  });

  // ---------------------------------------------------------------------------
  // Phase 6: Connected environments
  // ---------------------------------------------------------------------------
  app.post("/v1/connected/devices", requireAuth, (req, res) => {
    const ctx = (req as any).authContext;
    const { type, platform } = req.body as { type?: string; platform?: string };
    if (!type || !platform) return res.status(400).json({ error: "Missing type or platform" });
    try {
      const device = defaultConnected.registerDevice({
        userId: ctx.userId as any,
        type: type as any,
        platform: platform as any,
      });
      res.json({ device });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/connected/devices", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const devices = defaultConnected.listDevices(ctx.userId as any);
    res.json({ devices });
  });

  app.post("/v1/connected/devices/:deviceId/command", requireAuth, async (req, res) => {
    const ctx = (req as any).authContext;
    const { command, parameters, risk } = req.body as {
      command?: string; parameters?: any; risk?: string;
    };
    if (!command) return res.status(400).json({ error: "Missing command" });
    try {
      const result = await defaultConnected.commandDevice({
        deviceId: req.params.deviceId,
        userId: ctx.userId as any,
        command,
        parameters,
        risk: (risk ?? "reversible") as any,
      });
      res.json({ command: result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/connected/devices/:deviceId/emergency-stop", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const device = defaultConnected.emergencyStop(_req.params.deviceId, ctx.userId as any);
    if (!device) return res.status(404).json({ error: "Device not found" });
    res.json({ device, emergencyStop: true });
  });

  app.post("/v1/connected/devices/:deviceId/clear-emergency-stop", requireAuth, (_req, res) => {
    const ctx = (_req as any).authContext;
    const device = defaultConnected.clearEmergencyStop(_req.params.deviceId, ctx.userId as any);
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
  app.post("/v1/observability/metrics", requireAuth, (req, res) => {
    const { name, value, labels } = req.body as { name?: string; value?: number; labels?: any };
    if (!name || value === undefined) return res.status(400).json({ error: "Missing name or value" });
    defaultObservability.recordMetric(name, value, labels ?? {});
    res.json({ recorded: true });
  });

  app.get("/v1/observability/metrics", requireAuth, (req, res) => {
    const { name } = req.query as { name?: string };
    const metrics = defaultObservability.getMetrics(name);
    res.json({ metrics });
  });

  app.post("/v1/observability/logs", requireAuth, (req, res) => {
    const { level, message, service, labels } = req.body as {
      level?: string; message?: string; service?: string; labels?: any;
    };
    if (!level || !message || !service) return res.status(400).json({ error: "Missing fields" });
    defaultObservability.log(level as any, message, service, labels ?? {});
    res.json({ logged: true });
  });

  app.get("/v1/observability/logs", requireAuth, (req, res) => {
    const { level, service } = req.query as { level?: string; service?: string };
    const logs = defaultObservability.getLogs(level as any, service);
    res.json({ logs });
  });

  app.post("/v1/observability/health", requireAuth, (req, res) => {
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
      timestamp: new Date().toISOString(),
    };
    defaultObservability.setHealth(service, health);
    res.json({ health });
  });

  app.get("/v1/observability/health", requireAuth, (_req, res) => {
    const health = defaultObservability.listHealth();
    res.json({ health });
  });

  app.post("/v1/observability/alerts", requireAuth, (req, res) => {
    const { rule, severity, message } = req.body as { rule?: string; severity?: string; message?: string };
    if (!rule || !severity || !message) return res.status(400).json({ error: "Missing alert fields" });
    const alert = defaultObservability.triggerAlert(rule, severity as any, message);
    res.json({ alert });
  });

  app.get("/v1/observability/alerts", requireAuth, (req, res) => {
    const { resolved } = req.query as { resolved?: string };
    const alerts = defaultObservability.listAlerts(resolved === "true");
    res.json({ alerts });
  });

  app.post("/v1/observability/alerts/:id/resolve", requireAuth, (_req, res) => {
    const alert = defaultObservability.resolveAlert(_req.params.id);
    if (!alert) return res.status(404).json({ error: "Alert not found" });
    res.json({ alert });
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
