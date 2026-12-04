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
import { defaultKnowledge } from "../../../packages/knowledge/src/index.ts";
import { defaultAnalytics } from "../../../packages/analytics/src/index.ts";
import { defaultRoutines } from "../../../packages/routines/src/index.ts";
import { defaultApprovals } from "../../../packages/approvals/src/index.ts";
import { defaultHandoff } from "../../../packages/approvals/src/index.ts";
import { defaultVision } from "../../../packages/vision/src/index.ts";
import { defaultConnected } from "../../../packages/connected/src/index.ts";
import { defaultObservability } from "../../../packages/observability/src/index.ts";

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

  // ---------------------------------------------------------------------------
  // Phase 4: Knowledge / RAG
  // ---------------------------------------------------------------------------
  app.post("/v1/knowledge/ingest", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { source, title, content, contentType } = req.body as {
      source?: string; title?: string; content?: string; contentType?: string;
    };
    if (!source || !content) return res.status(400).json({ error: "Missing source or content" });
    try {
      const document = await defaultKnowledge.ingest({
        userId: session.userId as any,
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
    const session = (req as any).session;
    const { query, limit, accessScope } = req.body as {
      query?: string; limit?: number; accessScope?: string;
    };
    if (!query) return res.status(400).json({ error: "Missing query" });
    try {
      const results = await defaultKnowledge.retrieve({
        userId: session.userId as any,
        query,
        limit: limit ?? 5,
        accessScope,
      });
      res.json({ results });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/knowledge/documents", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    const documents = defaultKnowledge.listDocuments(session.userId as any);
    res.json({ documents });
  });

  // ---------------------------------------------------------------------------
  // Phase 4: Analytics
  // ---------------------------------------------------------------------------
  app.post("/v1/analytics/metrics", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { id, name, formula, unit, currency, timezone, fiscalPeriod, source, owner } = req.body as {
      id?: string; name?: string; formula?: string; unit?: string; currency?: string;
      timezone?: string; fiscalPeriod?: string; source?: string; owner?: string;
    };
    if (!id || !name || !formula || !unit || !source) {
      return res.status(400).json({ error: "Missing metric fields" });
    }
    defaultAnalytics.registerMetric({
      id: id as any,
      name,
      formula,
      unit,
      currency,
      timezone: timezone ?? "UTC",
      fiscalPeriod: fiscalPeriod ?? "calendar_month",
      source,
      owner: (owner ?? session.userId) as any,
    });
    res.json({ registered: true, metric: { id, name, formula, unit, source } });
  });

  app.post("/v1/analytics/metrics/:id/value", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { value, asOf, dateRangeStart, dateRangeEnd, assumptions, isForecast } = req.body as {
      value?: number; asOf?: string; dateRangeStart?: string; dateRangeEnd?: string;
      assumptions?: string[]; isForecast?: boolean;
    };
    if (value === undefined || !asOf || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing value fields" });
    }
    defaultAnalytics.recordValue({
      metricId: req.params.id as any,
      value,
      asOf,
      dateRangeStart,
      dateRangeEnd,
      source: `api:${session.userId}`,
      assumptions: assumptions ?? [],
      isForecast: isForecast ?? false,
    });
    res.json({ recorded: true });
  });

  app.get("/v1/analytics/metrics", requireAuth, (req, res) => {
    const session = (req as any).session;
    const metrics = defaultAnalytics.listMetrics(session.userId as any);
    res.json({ metrics });
  });

  app.get("/v1/analytics/query", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { metric, dateRangeStart, dateRangeEnd } = req.query as {
      metric?: string; dateRangeStart?: string; dateRangeEnd?: string;
    };
    if (!metric || !dateRangeStart || !dateRangeEnd) {
      return res.status(400).json({ error: "Missing metric/date range" });
    }
    try {
      const values = defaultAnalytics.query({
        userId: session.userId as any,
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
    const session = (req as any).session;
    const { title, metrics } = req.body as { title?: string; metrics?: any[] };
    if (!title || !metrics) return res.status(400).json({ error: "Missing title or metrics" });
    try {
      const report = defaultAnalytics.buildReport({ userId: session.userId as any, title, metrics });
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
    const session = (req as any).session;
    const input = req.body as any;
    if (!input.name) return res.status(400).json({ error: "Missing routine name" });
    try {
      const routine = defaultRoutines.createRoutine({
        userId: session.userId as any,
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
    const session = (_req as any).session;
    const routines = defaultRoutines.listRoutines(session.userId as any);
    res.json({ routines });
  });

  app.post("/v1/routines/:id/enable", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    const r = defaultRoutines.setEnabled(_req.params.id, true);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/disable", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    const r = defaultRoutines.setEnabled(_req.params.id, false);
    if (!r) return res.status(404).json({ error: "Routine not found" });
    res.json({ routine: r });
  });

  app.post("/v1/routines/:id/kill", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    try {
      const r = defaultRoutines.killRoutine(_req.params.id);
      if (!r) return res.status(404).json({ error: "Routine not found" });
      res.json({ routine: r, killed: true });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/routines/:id/execute", requireAuth, async (_req, res) => {
    const session = (_req as any).session;
    try {
      const out = await defaultRoutines.executeRoutine(_req.params.id, session.id);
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
    const session = (req as any).session;
    const { actionId, action, consequence, risk, idempotencyKey, expiresAt, context } = req.body as {
      actionId?: string; action?: string; consequence?: string; risk?: string;
      idempotencyKey?: string; expiresAt?: string; context?: any;
    };
    if (!actionId || !action || !idempotencyKey) {
      return res.status(400).json({ error: "Missing actionId, action, or idempotencyKey" });
    }
    const request = defaultApprovals.create({
      actionId: actionId as any,
      actor: session.id,
      accountId: session.userId as any,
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
    const session = (req as any).session;
    const { decision, reason } = req.body as { decision?: string; reason?: string };
    if (!decision) return res.status(400).json({ error: "Missing decision" });
    try {
      let result;
      if (decision === "approved") result = defaultApprovals.approve(req.params.actionId, session.id, reason);
      else if (decision === "rejected") result = defaultApprovals.reject(req.params.actionId, session.id, reason);
      else if (decision === "escalated") result = defaultApprovals.escalate(req.params.actionId, session.id, reason);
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
    const session = (req as any).session;
    const input = req.body as any;
    if (!input.goal || !input.reason) {
      return res.status(400).json({ error: "Missing goal or reason" });
    }
    try {
      const handoff = defaultHandoff.createHandoff({
        userId: session.userId as any,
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
    const session = (_req as any).session;
    const handoffs = defaultHandoff.listHandoffs(session.userId as any);
    res.json({ handoffs });
  });

  app.post("/v1/handoff/:id/resolve", requireAuth, (_req, res) => {
    const h = defaultHandoff.resolveHandoff(_req.params.id);
    if (!h) return res.status(404).json({ error: "Handoff not found" });
    res.json({ handoff: h });
  });

  app.post("/v1/handoff/ticket", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { handoffId, team, summary, priority } = req.body as {
      handoffId?: string; team?: string; summary?: string; priority?: string;
    };
    if (!handoffId || !team || !summary) {
      return res.status(400).json({ error: "Missing handoffId, team, or summary" });
    }
    try {
      const ticket = defaultHandoff.createTicket({
        handoffId,
        userId: session.userId as any,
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
    const session = (_req as any).session;
    const tickets = defaultHandoff.listTickets(session.userId as any);
    res.json({ tickets });
  });

  // ---------------------------------------------------------------------------
  // Phase 6: Vision / security checks
  // ---------------------------------------------------------------------------
  app.post("/v1/vision/snapshot", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { deviceId, purpose } = req.body as { deviceId?: string; purpose?: string };
    if (!deviceId || !purpose) return res.status(400).json({ error: "Missing deviceId or purpose" });
    try {
      const snapshot = await defaultVision.captureSnapshot({
        userId: session.userId as any,
        deviceId: deviceId as any,
        purpose,
      });
      res.json({ snapshot });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/analyze", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { snapshotId, remoteAuthorization } = req.body as {
      snapshotId?: string; remoteAuthorization?: boolean;
    };
    if (!snapshotId) return res.status(400).json({ error: "Missing snapshotId" });
    try {
      const result = await defaultVision.analyzeImage({
        snapshotId,
        userId: session.userId as any,
        remoteAuthorization: remoteAuthorization ?? false,
      });
      res.json({ result });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post("/v1/vision/security-check/start", requireAuth, (req, res) => {
    const session = (req as any).session;
    const { deviceId, durationMinutes } = req.body as { deviceId?: string; durationMinutes?: number };
    if (!deviceId) return res.status(400).json({ error: "Missing deviceId" });
    try {
      const mode = defaultVision.startSecurityCheck({
        userId: session.userId as any,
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
    const session = (_req as any).session;
    const modes = defaultVision.listSecurityChecks(session.userId as any);
    res.json({ modes });
  });

  app.post("/v1/vision/sensor", requireAuth, (req, res) => {
    const session = (req as any).session;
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
    const session = (req as any).session;
    const { type, platform } = req.body as { type?: string; platform?: string };
    if (!type || !platform) return res.status(400).json({ error: "Missing type or platform" });
    try {
      const device = defaultConnected.registerDevice({
        userId: session.userId as any,
        type: type as any,
        platform: platform as any,
      });
      res.json({ device });
    } catch (err: any) {
      res.status(400).json({ error: err.message });
    }
  });

  app.get("/v1/connected/devices", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    const devices = defaultConnected.listDevices(session.userId as any);
    res.json({ devices });
  });

  app.post("/v1/connected/devices/:deviceId/command", requireAuth, async (req, res) => {
    const session = (req as any).session;
    const { command, parameters, risk } = req.body as {
      command?: string; parameters?: any; risk?: string;
    };
    if (!command) return res.status(400).json({ error: "Missing command" });
    try {
      const result = await defaultConnected.commandDevice({
        deviceId: req.params.deviceId,
        userId: session.userId as any,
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
    const session = (_req as any).session;
    const device = defaultConnected.emergencyStop(_req.params.deviceId, session.userId as any);
    if (!device) return res.status(404).json({ error: "Device not found" });
    res.json({ device, emergencyStop: true });
  });

  app.post("/v1/connected/devices/:deviceId/clear-emergency-stop", requireAuth, (_req, res) => {
    const session = (_req as any).session;
    const device = defaultConnected.clearEmergencyStop(_req.params.deviceId, session.userId as any);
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
