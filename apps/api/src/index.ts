import express from "express";
import cors from "cors";
import { randomUUID } from "crypto";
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
  const planSteps: Array<{ action: string; tool?: string; risk: string; expectedResult?: string; verification?: string }> = [];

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
// App
// ---------------------------------------------------------------------------

export function createApp() {
  const app = express();
  app.use(cors());
  app.use(express.json());

  // In-memory session store keyed by a simple device id header.
  const deviceSessions = new Map<string, string>(); // deviceId -> sessionId

  function requireAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
    const sessionId = req.headers["x-session-id"] as string | undefined;
    const deviceId = req.headers["x-device-id"] as string | undefined;
    if (!sessionId) return res.status(401).json({ error: "Missing x-session-id" });
    const session = defaultAuth.validateSession(sessionId);
    if (!session) return res.status(401).json({ error: "Invalid or expired session" });
    (req as any).session = session;
    (req as any).deviceId = deviceId ?? session.deviceId;
    next();
  }

  // Health
  app.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "mark-api", time: nowIso() });
  });

  // Create / resolve a session for a device
  app.post("/v1/session", (req, res) => {
    const { userId, deviceId } = req.body as { userId?: string; deviceId?: string };
    const uid = userId ?? randomUUID() as any;
    const did = deviceId ?? randomUUID() as any;
    // Pair device
    defaultAuth.pairDevice(uid, did, "web");
    const session = defaultAuth.createSession(uid, did);
    deviceSessions.set(did, session.id);
    res.json({ sessionId: session.id, userId: uid, deviceId: did, expiresAt: session.expiresAt });
  });

  // Conversation: interpret + create task (+ auto-execute read-only steps)
  app.post("/v1/conversation", requireAuth, async (req, res) => {
    const { text, conversationId } = req.body as { text?: string; conversationId?: string };
    const session = (req as any).session;
    const deviceId = (req as any).deviceId;

    if (!text) return res.status(400).json({ error: "Missing text" });

    // Ensure a conversation exists
    let targetConvId = conversationId;
    if (!targetConvId) {
      const conv = defaultOrchestrator.createConversation(session.userId as any, deviceId as any, "Conversation");
      targetConvId = conv.id as any;
    }

    defaultOrchestrator.appendMessage(targetConvId as any, "user", text);

    const interpretation = interpret({ text, userId: session.userId as any, deviceId: deviceId as any, conversationId: targetConvId as any });
    const { task, confirmationCard } = defaultOrchestrator.createTask({
      userId: session.userId as any,
      deviceId: deviceId as any,
      conversationId: targetConvId as any,
      interpretation,
    });

    defaultOrchestrator.appendMessage(targetConvId as any, "assistant", `I'll help with: ${task.goal}`);

    // Auto-execute read-only steps when no confirmation is required.
    let stepResults: any[] = [];
    if (task.state === "executing" || task.state === "planned") {
      try {
        const out = await defaultOrchestrator.executeStep(task.id, session.id, "web");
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
  app.get("/v1/tasks/:id", requireAuth, (req, res) => {
    const task = defaultOrchestrator.getTask(req.params.id);
    if (!task) return res.status(404).json({ error: "Task not found" });
    res.json({ task });
  });

  // List tasks for user
  app.get("/v1/tasks", requireAuth, (req, res) => {
    const session = (req as any).session;
    const tasks = defaultOrchestrator.listTasks(session.userId as any);
    res.json({ tasks });
  });

  // Confirm a pending task
  app.post("/v1/tasks/:id/confirm", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { task, confirmed } = defaultOrchestrator.confirmTask(req.params.id, session.id);
    if (!confirmed) return res.status(409).json({ error: "Task not awaiting confirmation" });
    res.json({ task });
  });

  // Cancel a task
  app.post("/v1/tasks/:id/cancel", requireAuth, (req, res) => {
    const session = (req as any).session;
    const task = defaultOrchestrator.cancelTask(req.params.id, session.id);
    res.json({ task });
  });

  // Execute next step of a task
  app.post("/v1/tasks/:id/execute", requireAuth, async (req, res) => {
    const session = (req as any).session;
    try {
      const out = await defaultOrchestrator.executeStep(req.params.id, session.id, "web");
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
      { deviceId, capability: "voice", available: true },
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
    const session = (req as any).session;
    const clients = defaultIntegrations.list(session.userId as any);
    res.json({ integrations: clients.map((c) => c.connection()) });
  });

  // Start OAuth flow for a provider
  app.post("/v1/integrations/connect", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { provider, redirectUri } = req.body as { provider?: string; redirectUri?: string };
    if (!provider) return res.status(400).json({ error: "Missing provider" });
    const client = defaultIntegrations.create({
      userId: session.userId as any,
      integrationId: `int_${crypto.randomUUID()}` as any,
      provider,
      scopes: ["read_only"],
      baseUrl: `https://api.${provider}.com`,
    });
    const { authUrl, state, codeVerifier } = client.oauthStart(redirectUri ?? `${req.headers.origin ?? "http://localhost:5173"}/auth/callback`);
    // Temporarily store verifier keyed by state for callback validation
    (globalThis as any).__mark_oauth_state ??= new Map();
    (globalThis as any).__mark_oauth_state.set(state, { codeVerifier, userId: session.userId, provider });
    res.json({ authUrl, state, provider });
  });

  // Complete OAuth flow
  app.post("/v1/integrations/complete", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { provider, state, code, codeVerifier } = req.body as { provider?: string; state?: string; code?: string; codeVerifier?: string };
    if (!provider || !state || !code) {
      return res.status(400).json({ error: "Missing provider, state, or code" });
    }
    const store = (globalThis as any).__mark_oauth_state as Map<string, any>;
    const entry = store.get(state);
    if (!entry || entry.userId !== session.userId || entry.provider !== provider) {
      return res.status(400).json({ error: "Invalid OAuth state" });
    }
    const client = defaultIntegrations.create({
      userId: session.userId as any,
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
    const session = (req as any).session;
    const provider = req.params.provider;
    const client = defaultIntegrations.get(session.userId as any, provider);
    if (!client) return res.status(404).json({ error: "Integration not connected" });
    await client.disconnect();
    defaultIntegrations.remove(session.userId as any, provider);
    res.json({ disconnected: true, provider });
  });

  // Execute an integration-backed tool
  app.post("/v1/integrations/execute", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { toolId, input } = req.body as { toolId?: string; input?: unknown };
    if (!toolId) return res.status(400).json({ error: "Missing toolId" });
    const tool = defaultRegistry.get(toolId);
    if (!tool) return res.status(404).json({ error: "Tool not found" });
    // Integration-backed tools require userId + provider in input
    const fullInput = { ...(input ?? {}), userId: session.userId, provider: (input as any)?.provider ?? "email" };
    try {
      const result = await defaultRegistry.execute(toolId, fullInput);
      res.json({ toolId, result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  // Policy decision preview
  app.post("/v1/policy/evaluate", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { toolId, input, risk, platform } = req.body as {
      toolId?: string; input?: unknown; risk?: string; platform?: string;
    };
    const decision = defaultPolicy.evaluate({
      actor: session.id,
      accountId: session.userId as any,
      toolId: toolId ?? "unknown",
      input: input ?? {},
      risk: (risk ?? "read") as any,
      platform: (platform ?? "web") as any,
    });
    res.json(decision);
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
