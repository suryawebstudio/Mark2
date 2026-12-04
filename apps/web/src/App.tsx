import React, { useState, useEffect, useCallback, useRef } from "react";

const API = "/api";

type TaskState =
  | "planned"
  | "waiting_for_permission"
  | "waiting_for_confirmation"
  | "executing"
  | "succeeded"
  | "pending"
  | "rejected"
  | "failed"
  | "timed_out"
  | "not_found"
  | "ambiguous"
  | "cancelled"
  | "needs_human_review";

type Message = {
  id: string;
  role: "user" | "assistant" | "system" | "tool";
  content: string;
  sources?: string[];
  createdAt: string;
};

type Task = {
  id: string;
  userId: string;
  deviceId: string;
  goal: string;
  state: TaskState;
  plan?: Array<{
    step: number;
    action: string;
    tool?: string;
    risk: string;
    expectedResult?: string;
    verification?: string;
    status: string;
  }>;
  currentStepIndex?: number;
  pendingConfirmation?: any;
  error?: string;
  createdAt: string;
  updatedAt: string;
};

type ConfirmationCard = {
  actionId: string;
  action: string;
  account?: string;
  recipient?: string;
  content?: string;
  amount?: string;
  device?: string;
  consequence: string;
  risk: string;
  expiresAt: string;
};

type Capability = { deviceId: string; capability: string; available: boolean; detail?: any };

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

export default function App() {
  const [session, setSession] = useState<{ sessionId: string; userId: string; deviceId: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<Message[]>([]);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [currentTask, setCurrentTask] = useState<Task | null>(null);
  const [confirmationCard, setConfirmationCard] = useState<ConfirmationCard | null>(null);
  const [capabilities, setCapabilities] = useState<Capability[]>([]);
  const [integrations, setIntegrations] = useState<Array<{ integrationId: string; provider: string; scopes: string[]; status: string; connectedAt: string }>>([]);
  const [oauthState, setOAuthState] = useState<{ authUrl: string; state: string; provider: string } | null>(null);
  const [input, setInput] = useState("");
  const [openPanel, setOpenPanel] = useState<"tasks" | "capabilities" | "integrations" | null>(null);
  const [lastResult, setLastResult] = useState<any>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const convIdRef = useRef<string | null>(null);

  useEffect(() => {
    init();
  }, []);

  async function init() {
    try {
      const res = await fetch(`${API}/v1/session`, { method: "POST", body: JSON.stringify({}), headers: { "Content-Type": "application/json" } });
      const data = await res.json();
      setSession({ sessionId: data.sessionId, userId: data.userId, deviceId: data.deviceId });
      fetchCapabilities(data.deviceId);
      fetchIntegrations();
    } catch (err) {
      console.error("session init failed", err);
    }
  }

  async function fetchCapabilities(deviceId: string) {
    try {
      const res = await fetch(`${API}/v1/capabilities/${deviceId}`);
      const data = await res.json();
      setCapabilities(data.capabilities ?? []);
    } catch (err) {
      console.error("capabilities failed", err);
    }
  }

  async function fetchIntegrations() {
    if (!session) return;
    try {
      const res = await fetch(`${API}/v1/integrations`, { headers: headers() });
      const data = await res.json();
      setIntegrations(data.integrations ?? []);
    } catch (err) {
      console.error("integrations failed", err);
    }
  }

  async function connectIntegration(provider: string) {
    if (!session) return;
    try {
      const res = await fetch(`${API}/v1/integrations/connect`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ provider, redirectUri: `${window.location.origin}/auth/callback` }),
      });
      const data = await res.json();
      setOAuthState(data);
      // Open the provider auth URL in a new tab
      window.open(data.authUrl, "_blank");
    } catch (err: any) {
      addSystemMessage(`Connect failed: ${err.message}`);
    }
  }

  async function completeOAuth(state: string, code: string, verifier: string) {
    if (!session) return;
    try {
      const res = await fetch(`${API}/v1/integrations/complete`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ provider: oauthState?.provider ?? "email", state, code, codeVerifier: verifier }),
      });
      const data = await res.json();
      setOAuthState(null);
      await fetchIntegrations();
      addSystemMessage(`Connected to ${data.integration?.provider ?? "integration"}`);
    } catch (err: any) {
      addSystemMessage(`OAuth complete failed: ${err.message}`);
    }
  }

  async function disconnectIntegration(provider: string) {
    if (!session) return;
    try {
      await fetch(`${API}/v1/integrations/${provider}/disconnect`, { method: "POST", headers: headers() });
      await fetchIntegrations();
      addSystemMessage(`Disconnected ${provider}`);
    } catch (err: any) {
      addSystemMessage(`Disconnect failed: ${err.message}`);
    }
  }

  const headers = () => ({
    "Content-Type": "application/json",
    ...(session ? { "x-session-id": session.sessionId, "x-device-id": session.deviceId } : {}),
  });

  async function send() {
    const text = input.trim();
    if (!text || !session) return;
    setInput("");
    setLoading(true);
    setLastResult(null);

    const optimistic: Message = { id: "opt_" + Date.now(), role: "user", content: text, createdAt: new Date().toISOString() };
    setMessages((m) => [...m, optimistic]);
    scrollToBottom();

    try {
      const res = await fetch(`${API}/v1/conversation`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ text, conversationId: convIdRef.current ?? undefined }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      convIdRef.current = data.conversationId ?? convIdRef.current;

      const assistant: Message = {
        id: "msg_" + Date.now(),
        role: "assistant",
        content: `I’ll help with: ${data.task?.goal ?? "your request"}`,
        createdAt: new Date().toISOString(),
      };
      setMessages((m) => [...m.filter((x) => x.id !== optimistic.id), optimistic, assistant]);

      if (data.task) {
        setCurrentTask(data.task);
        setTasks((t) => [...t.filter((x) => x.id !== data.task.id), data.task]);
      }
      if (data.confirmationCard) {
        setConfirmationCard(data.confirmationCard);
      }
      if (data.stepResults?.length) {
        setLastResult(data.stepResults[data.stepResults.length - 1]);
        addSystemMessage(`Step complete: ${JSON.stringify(data.stepResults[data.stepResults.length - 1]?.result ?? data.stepResults[data.stepResults.length - 1]?.error)}`);
      }
    } catch (err: any) {
      addSystemMessage(`Error: ${err.message}`);
    } finally {
      setLoading(false);
      scrollToBottom();
    }
  }

  async function refreshTasks() {
    if (!session) return;
    try {
      const res = await fetch(`${API}/v1/tasks`, { headers: headers() });
      const data = await res.json();
      setTasks(data.tasks ?? []);
    } catch (err) {
      console.error("refresh tasks failed", err);
    }
  }

  async function confirmTask() {
    if (!currentTask?.id || !session) return;
    setLoading(true);
    try {
      const res = await fetch(`${API}/v1/tasks/${currentTask.id}/confirm`, { method: "POST", headers: headers() });
      const data = await res.json();
      setCurrentTask(data.task);
      setTasks((t) => t.map((x) => (x.id === data.task.id ? data.task : x)));
      setConfirmationCard(null);
      addSystemMessage("Action confirmed and executing.");
    } catch (err: any) {
      addSystemMessage(`Confirm failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }

  async function cancelTask() {
    if (!currentTask?.id || !session) return;
    setLoading(true);
    try {
      const res = await fetch(`${API}/v1/tasks/${currentTask.id}/cancel`, { method: "POST", headers: headers() });
      const data = await res.json();
      setCurrentTask(data.task);
      setTasks((t) => t.map((x) => (x.id === data.task.id ? data.task : x)));
      setConfirmationCard(null);
    } catch (err: any) {
      addSystemMessage(`Cancel failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }

  async function executeStep() {
    if (!currentTask?.id || !session) return;
    setLoading(true);
    try {
      const res = await fetch(`${API}/v1/tasks/${currentTask.id}/execute`, { method: "POST", headers: headers() });
      const data = await res.json();
      setCurrentTask(data.task);
      setTasks((t) => t.map((x) => (x.id === data.task.id ? data.task : x)));
      setLastResult(data.result);
      addSystemMessage(`Step ${data.step?.step ?? "?"} executed.`);
      if (data.task.state === "waiting_for_confirmation" && data.task.pendingConfirmation) {
        setConfirmationCard(data.task.pendingConfirmation);
      }
    } catch (err: any) {
      addSystemMessage(`Execute failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }

  function addSystemMessage(content: string) {
    const msg: Message = { id: "sys_" + Date.now(), role: "system", content, createdAt: new Date().toISOString() };
    setMessages((m) => [...m, msg]);
  }

  function scrollToBottom() {
    requestAnimationFrame(() => {
      const el = scrollRef.current;
      if (el) el.scrollTop = el.scrollHeight;
    });
  }

  const riskChip = (risk: string) => <span className={`risk ${risk}`}>{risk}</span>;

  if (!session) {
    return (
      <div className="app">
        <div style={{ padding: 40, color: "#9aa0a8" }}>Initializing MARK session…</div>
      </div>
    );
  }

  return (
    <div className="app">
      <div className="sidebar">
        <div className="brand">
          <span className="mark" />
          <span>MARK</span>
        </div>
        <div style={{ padding: 16, fontSize: 12, color: "#9aa0a8", borderBottom: "1px solid #272a33" }}>
          Device: {session.deviceId.slice(0, 8)}…<br />
          Platform: web
        </div>
        <div style={{ padding: "12px 16px" }}>
          <button onClick={() => setOpenPanel("tasks")} style={{ width: "100%", textAlign: "left", padding: 8 }}><b>Tasks</b></button>
          <button onClick={() => setOpenPanel("capabilities")} style={{ width: "100%", textAlign: "left", padding: 8, marginTop: 6 }}><b>Capabilities</b></button>
          <button onClick={() => setOpenPanel("integrations")} style={{ width: "100%", textAlign: "left", padding: 8, marginTop: 6 }}><b>Integrations</b></button>
          <button onClick={refreshTasks} style={{ width: "100%", textAlign: "left", padding: 8, marginTop: 6, opacity: 0.6 }}>Refresh</button>
        </div>
        <div style={{ padding: 16, fontSize: 11, color: "#667085" }}>
          MARK — personal AI operating system<br />
          Phase 1: Foundation + Core assistant<br />
          Read-only tools auto-execute; writes require confirmation.
        </div>
      </div>

      <div className="main">
        <div className="header">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div className="status" data-state={currentTask?.state ?? "idle"}>
              <span className="dot" />
              <span>{currentTask ? `Task: ${currentTask.state.replace("_", " ")}` : "Idle"}</span>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <button className="toggle" onClick={() => setOpenPanel("capabilities")}>Capabilities</button>
            <button className="toggle" onClick={() => setOpenPanel("tasks")}>Tasks</button>
          </div>
        </div>

        <div className="conversation-area" ref={scrollRef}>
          {messages.length === 0 && (
            <div className="empty">
              <div style={{ fontSize: 16, fontWeight: 600, marginBottom: 6 }}>MARK</div>
              <div style={{ color: "#9aa0a8" }}>Say or type a request. Try:<br />
                • “What is on my schedule today?”<br />
                • “Search the web and compare laptops.”<br />
                • “Draft an email to Sarah.”<br />
                • “Extract this document.”
              </div>
            </div>
          )}
          {messages.map((m) => (
            <div key={m.id} className={`msg ${m.role}`}>
              <div className="avatar">{m.role === "user" ? "U" : m.role === "assistant" ? "M" : "S"}</div>
              <div className="content">
                <div className="bubble">{m.content}</div>
                {m.sources?.length && (
                  <div className="source">Sources: {m.sources.join(", ")}</div>
                )}
                <div className="meta">{new Date(m.createdAt).toLocaleTimeString()} &middot; {m.role}</div>
              </div>
            </div>
          ))}
          {loading && <div className="msg assistant"><div className="avatar">M</div><div className="content"><div className="bubble">MARK is thinking…</div></div></div>}
        </div>

        <div className="composer">
          <button aria-label="Microphone" title="Mic" style={{ width: 38, height: 38, borderRadius: 10, border: "1px solid #272a33", background: "#1a1d26", color: "#e8eaed", display: "grid", placeItems: "center", fontSize: 16 }}>🎙</button>
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && (e.preventDefault(), send())}
            placeholder="Ask MARK…"
            rows={1}
          />
          <button className="send" onClick={send} disabled={loading || !input.trim()}>➤</button>
        </div>
      </div>

      {/* Overlay panels */}
      <div className={`panels ${openPanel ? "open" : ""}`}>
        {openPanel === "tasks" && (
          <div className="panel">
            <div className="panel head">
              <span>Tasks</span>
              <span className="panel close" onClick={() => setOpenPanel(null)}>&times;</span>
            </div>
            <div className="panel body">
              <div className="section title">Current task</div>
              {currentTask ? (
                <>
                  <div className="task-card">
                    <div className="goal">{currentTask.goal}</div>
                    <div className="state">{currentTask.state} &middot; updated {new Date(currentTask.updatedAt).toLocaleTimeString()}</div>
                    {currentTask.error && <div style={{ color: "#f87171", fontSize: 12, marginTop: 6 }}>{currentTask.error}</div>}
                    {(currentTask.plan ?? []).map((s) => (
                      <div key={s.step} className={`plan-step ${s.status === "succeeded" ? "done" : ""}`}>
                        <span className="num">{s.step}</span>
                        <span>{s.action}</span>
                        {s.tool && <span className={`risk ${s.risk}`}>{s.risk}</span>}
                      </div>
                    ))}
                    <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                      {currentTask.state === "waiting_for_confirmation" && (
                        <>
                          <button className="btn primary" onClick={confirmTask} disabled={loading}>Confirm</button>
                          <button className="btn secondary" onClick={cancelTask} disabled={loading}>Cancel</button>
                        </>
                      )}
                      {(
                        currentTask.state === "executing" ||
                        currentTask.state === "planned"
                      ) ? (
                        <button className="btn secondary" onClick={executeStep} disabled={loading}>Run next step</button>
                      ) : null}
                      <button className="btn danger" onClick={cancelTask} disabled={loading}>Cancel task</button>
                    </div>
                  </div>

                  {confirmationCard && (
                    <div className="confirm-card">
                      <div className="title">Confirmation required</div>
                      <div className="row"><span className="k">Action</span><span>{confirmationCard.action}</span></div>
                      {confirmationCard.account && <div className="row"><span className="k">Account</span><span>{confirmationCard.account}</span></div>}
                      {confirmationCard.recipient && <div className="row"><span className="k">Recipient</span><span>{confirmationCard.recipient}</span></div>}
                      {confirmationCard.content && <div className="row"><span className="k">Content</span><span>{confirmationCard.content}</span></div>}
                      {confirmationCard.amount && <div className="row"><span className="k">Amount</span><span>{confirmationCard.amount}</span></div>}
                      <div className="row"><span className="k">Risk</span><span>{confirmationCard.risk}</span></div>
                      <div className="row"><span className="k">Consequence</span><span>{confirmationCard.consequence}</span></div>
                      <div className="actions">
                        <button className="btn primary" onClick={confirmTask} disabled={loading}>Confirm</button>
                        <button className="btn danger" onClick={cancelTask} disabled={loading}>Deny</button>
                      </div>
                    </div>
                  )}

                  <div className="section title" style={{ marginTop: 14 }}>Recent tasks</div>
                  {tasks.slice(0, 8).map((t) => (
                    <div key={t.id} className="item" style={{ cursor: "pointer" }} onClick={() => setCurrentTask(t)}>
                      <div className="name">{t.goal}</div>
                      <div className="meta">{t.state}</div>
                    </div>
                  ))}
                </>
              ) : (
                <div style={{ color: "#667085", fontSize: 13 }}>No active task.</div>
              )}
            </div>
          </div>
        )}
        {openPanel === "capabilities" && (
          <div className="panel right">
            <div className="panel head">
              <span>Capabilities</span>
              <span className="panel close" onClick={() => setOpenPanel(null)}>&times;</span>
            </div>
            <div className="panel body">
              <div className="section title">This device</div>
              {capabilities.length ? (
                capabilities.map((c) => (
                  <div key={c.capability} className="item">
                    <div className="name">{c.capability}</div>
                    <div className="meta">{c.available ? "Available" : "Unavailable"}</div>
                  </div>
                ))
              ) : (
                <div style={{ color: "#667085", fontSize: 13 }}>No capabilities reported.</div>
              )}
              <div className="section title" style={{ marginTop: 14 }}>Read-only tools</div>
              <div style={{ color: "#667085", fontSize: 12 }}>search_web · get_calendar · extract_document</div>
              <div className="section title">Draft tools (confirm before send)</div>
              <div style={{ color: "#667085", fontSize: 12 }}>draft_email</div>
            </div>
          </div>
        )}
        {openPanel === "integrations" && (
          <div className="panel right">
            <div className="panel head">
              <span>Integrations</span>
              <span className="panel close" onClick={() => setOpenPanel(null)}>&times;</span>
            </div>
            <div className="panel body">
              <div className="section title">Connected accounts</div>
              {integrations.length ? (
                integrations.map((c) => (
                  <div key={c.provider} className="item">
                    <div className="name">{c.provider}</div>
                    <div className="meta">{c.status} &middot; {c.scopes.join(", ")} &middot; connected {new Date(c.connectedAt).toLocaleTimeString()}</div>
                    <button className="btn danger" onClick={() => disconnectIntegration(c.provider)} style={{ marginTop: 6, padding: "6px 10px", fontSize: 12 }}>Disconnect</button>
                  </div>
                ))
              ) : (
                <div style={{ color: "#667085", fontSize: 13 }}>No connected integrations.</div>
              )}
              <div className="section title" style={{ marginTop: 16 }}>Connect provider</div>
              <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
                <button className="btn secondary" onClick={() => connectIntegration("email")} style={{ flex: 1 }}>Email</button>
                <button className="btn secondary" onClick={() => connectIntegration("calendar")} style={{ flex: 1 }}>Calendar</button>
                <button className="btn secondary" onClick={() => connectIntegration("contacts")} style={{ flex: 1 }}>Contacts</button>
                <button className="btn secondary" onClick={() => connectIntegration("files")} style={{ flex: 1 }}>Files</button>
                <button className="btn secondary" onClick={() => connectIntegration("browser")} style={{ flex: 1 }}>Browser</button>
              </div>
              {oauthState && (
                <div className="confirm-card">
                  <div className="title">Complete OAuth for {oauthState.provider}</div>
                  <div className="row"><span className="k">Auth URL</span><span style={{ fontSize: 11, wordBreak: "break-all" }}>{oauthState.authUrl}</span></div>
                  <div style={{ marginTop: 8 }}>
                    <label style={{ display: "block", fontSize: 11, color: "#9aa0a8", marginBottom: 4 }}>State</label>
                    <input style={{ width: "100%", padding: 6, background: "#1a1d26", border: "1px solid #272a33", color: "#e8eaed", borderRadius: 6 }} value={oauthState.state} readOnly />
                  </div>
                  <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
                    <input id="oauth_code" placeholder="code" style={{ flex: 1, padding: 6, background: "#1a1d26", border: "1px solid #272a33", color: "#e8eaed", borderRadius: 6 }} />
                    <input id="oauth_verifier" placeholder="verifier" style={{ flex: 1, padding: 6, background: "#1a1d26", border: "1px solid #272a33", color: "#e8eaed", borderRadius: 6 }} />
                    <button className="btn primary" onClick={() => completeOAuth(oauthState.state, (document.getElementById("oauth_code") as HTMLInputElement).value, (document.getElementById("oauth_verifier") as HTMLInputElement).value)}>Complete</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
