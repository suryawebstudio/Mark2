import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import Waves from "./components/reactbits/Waves.tsx";
import { markApi } from "./api-client.ts";
import PasswordResetScreen, { hasPasswordResetLink } from "./PasswordResetScreen.tsx";
import "./voice-chat.css";

type Section = "Assistant" | "Tasks" | "Capabilities" | "Integrations" | "Knowledge" | "Analytics" | "Approvals" | "Routines" | "Handoff" | "Devices" | "Security" | "Observability";
type Session = { userId: string; accountId?: string; deviceId: string; expiresAt: string; csrfToken?: string };
type Message = { id: string; role: "user" | "assistant" | "system"; content: string; createdAt: string };
type OAuthState = { authUrl: string; state: string; provider: string };
type WorkspaceData = {
  tasks: any[]; capabilities: any[]; tools: any[]; integrations: any[]; documents: any[];
  metrics: any[]; routines: any[]; approvals: any[]; handoffs: any[]; security: any[];
  connectedDevices: any[]; authDevices: any[]; health: any[]; alerts: any[];
};
type BrowserSpeechResult = { isFinal: boolean; 0?: { transcript: string } };
type BrowserSpeechRecognition = {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  onstart: (() => void) | null;
  onresult: ((event: { results: ArrayLike<BrowserSpeechResult> }) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
};
type BrowserSpeechRecognitionConstructor = new () => BrowserSpeechRecognition;
type SpeechWindow = Window & {
  SpeechRecognition?: BrowserSpeechRecognitionConstructor;
  webkitSpeechRecognition?: BrowserSpeechRecognitionConstructor;
};

const EMPTY_DATA: WorkspaceData = {
  tasks: [], capabilities: [], tools: [], integrations: [], documents: [], metrics: [], routines: [],
  approvals: [], handoffs: [], security: [], connectedDevices: [], authDevices: [], health: [], alerts: [],
};
const navigation: Array<{ name: Section; glyph: string; group?: string }> = [
  { name: "Assistant", glyph: "⌘", group: "WORKSPACE" },
  { name: "Tasks", glyph: "▤" },
  { name: "Capabilities", glyph: "⌁" },
  { name: "Integrations", glyph: "⊙", group: "MANAGE" },
  { name: "Knowledge", glyph: "⌑" },
  { name: "Analytics", glyph: "▥" },
  { name: "Approvals", glyph: "✓" },
  { name: "Routines", glyph: "↻" },
  { name: "Handoff", glyph: "⇄", group: "SYSTEM" },
  { name: "Devices", glyph: "▣" },
  { name: "Security", glyph: "◇" },
  { name: "Observability", glyph: "⌇" },
];
const prompts = ["What needs my attention today?", "Find something in my knowledge base", "Review my connected services"];
const deviceKey = (email: string) => `mark2.device.${email.trim().toLowerCase()}`;
const formatDate = (value?: string) => value ? new Date(value).toLocaleString() : "—";
const idempotencyKey = () => crypto.randomUUID();

function AuthScreen({ onAuthenticated, onForgotPassword }: { onAuthenticated: (session: Session) => void; onForgotPassword: () => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [deviceId, setDeviceId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (email && mode === "login") setDeviceId(localStorage.getItem(deviceKey(email)) || "");
  }, [email, mode]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      if (mode === "login") {
        const rememberedDevice = deviceId.trim() || localStorage.getItem(deviceKey(email)) || "";
        if (!rememberedDevice) throw new Error("This account needs a trusted device ID. Use the browser where you registered, or enter the device ID from an existing trusted session.");
        const tokens = await markApi.request<any>("/v1/auth/login", {
          method: "POST", body: JSON.stringify({ email, password, deviceId: rememberedDevice, platform: "web" }),
        });
        markApi.acceptAuth(tokens);
      } else {
        const tokens = await markApi.request<any>("/v1/auth/register", {
          method: "POST", body: JSON.stringify({ email, password, accountType: "personal" }),
        });
        markApi.acceptAuth(tokens);
      }
      const session = await markApi.request<Session>("/v1/auth/session");
      markApi.acceptAuth(session);
      localStorage.setItem(deviceKey(email), session.deviceId);
      onAuthenticated(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  return <main className="auth-page">
    <div className="auth-waves" aria-hidden="true"><Waves lineColor="#dadeda" accentColor="#fff" backgroundColor="transparent" spacing={9} lineWidth={0.65} amplitude={26} scale={0.8} twist={0.7} speed={0.35} variation={4} mouseInteraction={false} clickRipple={false} intro={false} fade={0.65} opacity={0.34} className="hero-waves" /></div>
    <a className="auth-brand" href="/"><span>MARK</span><small>PERSONAL OS</small></a>
    <section className="auth-card">
      <div className="eyebrow"><span className="eyebrow-line" /> PRIVATE WORKSPACE <span className="eyebrow-line" /></div>
      <h1>{mode === "login" ? "Welcome back" : "Create your workspace"}<span className="title-period">.</span></h1>
      <p className="auth-copy">{mode === "login" ? "Sign in to continue to your personal workspace." : "Your account is protected by a trusted browser session."}</p>
      <form onSubmit={submit} className="auth-form">
        <label htmlFor="auth-email">Email</label>
        <input id="auth-email" type="email" autoComplete="email" required value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" />
        <label htmlFor="auth-password">Password</label>
        <div className="auth-password-field"><input id="auth-password" type={showPassword ? "text" : "password"} autoComplete={mode === "login" ? "current-password" : "new-password"} minLength={8} maxLength={128} required value={password} onChange={e => setPassword(e.target.value)} placeholder="At least 8 characters" /><button className="auth-password-toggle" type="button" aria-label={showPassword ? "Hide password" : "Show password"} aria-pressed={showPassword} onClick={() => setShowPassword(value => !value)}>{showPassword ? "Hide" : "Show"}</button></div>
        {mode === "login" && <button className="auth-secondary" type="button" onClick={onForgotPassword}>Forgot password?</button>}
        {mode === "login" && <>
          <label htmlFor="auth-device">Trusted device ID <span className="optional-label">optional if remembered</span></label>
          <input id="auth-device" type="text" autoComplete="off" value={deviceId} onChange={e => setDeviceId(e.target.value)} placeholder="Saved on this browser after registration" />
          <p className="field-note">Mark requires a registered, trusted device for sign-in. This browser remembers its device after first registration.</p>
        </>}
        {error && <div className="auth-error" role="alert">{error}</div>}
        <button className="auth-submit" type="submit" disabled={busy}>{busy ? "Connecting…" : mode === "login" ? "Sign in" : "Create account"}<span>→</span></button>
      </form>
      <div className="auth-switch">{mode === "login" ? "New to Mark?" : "Already have an account?"}<button type="button" onClick={() => { setMode(mode === "login" ? "register" : "login"); setError(""); }}>{mode === "login" ? "Create an account" : "Sign in"}</button></div>
      <p className="auth-footnote">Credentials are sent only to your configured Mark API.</p>
    </section>
  </main>;
}

export default function Mark2App() {
  const [section, setSection] = useState<Section>("Assistant");
  const [mobileNav, setMobileNav] = useState(false);
  const [session, setSession] = useState<Session | null>(null);
  const [passwordResetMode, setPasswordResetMode] = useState<"forgot" | "reset" | null>(() => hasPasswordResetLink() ? "reset" : null);
  const [checkingSession, setCheckingSession] = useState(true);
  const [apiState, setApiState] = useState<"checking" | "ready" | "offline">("checking");
  const [data, setData] = useState<WorkspaceData>(EMPTY_DATA);
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState("");
  const [voiceReplies, setVoiceReplies] = useState(false);
  const [voiceInputState, setVoiceInputState] = useState<"idle" | "starting" | "listening" | "stopping">("idle");
  const [voiceStatus, setVoiceStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [currentTask, setCurrentTask] = useState<any>(null);
  const [confirmation, setConfirmation] = useState<any>(null);
  const [oauth, setOAuth] = useState<OAuthState | null>(null);
  const [oauthCode, setOAuthCode] = useState("");
  const [oauthVerifier, setOAuthVerifier] = useState("");
  const [knowledgeQuery, setKnowledgeQuery] = useState("");
  const [knowledgeResults, setKnowledgeResults] = useState<any[]>([]);
  const [ingestForm, setIngestForm] = useState({ title: "", source: "web", content: "" });
  const [integrationProvider, setIntegrationProvider] = useState("email");
  const messageEndRef = useRef<HTMLDivElement>(null);
  const conversationIdRef = useRef<string | undefined>(undefined);
  const recognitionRef = useRef<BrowserSpeechRecognition | null>(null);
  const voiceRepliesRef = useRef(false);
  const speechOutputAvailable = typeof window !== "undefined" && typeof window.speechSynthesis !== "undefined" && typeof SpeechSynthesisUtterance !== "undefined";

  function cancelVoiceInput() {
    const recognition = recognitionRef.current;
    if (recognition) {
      recognition.onstart = null;
      recognition.onresult = null;
      recognition.onerror = null;
      recognition.onend = null;
      try { recognition.abort(); } catch { /* The browser may already have stopped listening. */ }
    }
    recognitionRef.current = null;
    setVoiceInputState("idle");
    setVoiceStatus("");
  }

  function startVoiceInput() {
    if (!window.isSecureContext) {
      setVoiceStatus("Microphone access requires a secure HTTPS connection.");
      return;
    }
    const speechWindow = window as SpeechWindow;
    const Recognition = speechWindow.SpeechRecognition || speechWindow.webkitSpeechRecognition;
    if (!Recognition) {
      setVoiceStatus("Voice input is unavailable in this browser. You can still type your message.");
      return;
    }
    if (speechOutputAvailable) window.speechSynthesis.cancel();
    let finalTranscript = "";
    let latestTranscript = "";
    let recognitionError = "";
    try {
      const recognition = new Recognition();
      recognition.lang = navigator.language || "en-US";
      recognition.continuous = false;
      recognition.interimResults = true;
      recognition.onstart = () => {
        setVoiceInputState("listening");
        setVoiceStatus("Listening… speak now, then tap Stop.");
      };
      recognition.onresult = event => {
        const finalParts: string[] = [];
        const interimParts: string[] = [];
        for (let index = 0; index < event.results.length; index += 1) {
          const result = event.results[index];
          const transcript = result?.[0]?.transcript?.trim();
          if (!transcript) continue;
          (result.isFinal ? finalParts : interimParts).push(transcript);
        }
        finalTranscript = finalParts.join(" ").trim();
        latestTranscript = [...finalParts, ...interimParts].join(" ").trim();
        setVoiceStatus("Listening…");
      };
      recognition.onerror = event => {
        const messages: Record<string, string> = {
          "not-allowed": "Microphone access is blocked. Allow it in browser settings and try again.",
          "service-not-allowed": "Browser speech recognition is blocked for this site.",
          "audio-capture": "No microphone is available.",
          network: "The browser speech service is unavailable. Try again later.",
          "no-speech": "No speech detected. Tap Talk to try again.",
          aborted: "Voice input was cancelled.",
        };
        recognitionError = messages[event.error] || "Voice input stopped unexpectedly. Try again.";
        setVoiceStatus(recognitionError);
      };
      recognition.onend = () => {
        if (recognitionRef.current === recognition) recognitionRef.current = null;
        setVoiceInputState("idle");
        const transcript = (finalTranscript || latestTranscript).trim();
        if (transcript) {
          setDraft(current => current.trim() ? `${current.trim()} ${transcript}` : transcript);
          setVoiceStatus("Transcript ready. Review it, then send.");
        } else if (recognitionError) {
          setVoiceStatus(recognitionError);
        } else {
          setVoiceStatus("No speech detected. Tap Talk to try again.");
        }
      };
      recognitionRef.current = recognition;
      setVoiceInputState("starting");
      setVoiceStatus("Requesting microphone access…");
      recognition.start();
    } catch {
      recognitionRef.current = null;
      setVoiceInputState("idle");
      setVoiceStatus("Voice input couldn't start. Check microphone access and try again.");
    }
  }

  function toggleVoiceInput() {
    if (voiceInputState !== "idle") {
      if (recognitionRef.current) {
        setVoiceInputState("stopping");
        setVoiceStatus("Finishing voice input…");
        try { recognitionRef.current.stop(); } catch {
          try { recognitionRef.current.abort(); } catch { /* The browser may already have stopped listening. */ }
          recognitionRef.current = null;
          setVoiceInputState("idle");
          setVoiceStatus("Voice input couldn't stop cleanly. Tap Talk to try again.");
        }
      }
      return;
    }
    startVoiceInput();
  }

  function toggleVoiceReplies() {
    if (!speechOutputAvailable) {
      setVoiceStatus("Spoken replies are unavailable in this browser.");
      return;
    }
    const next = !voiceRepliesRef.current;
    voiceRepliesRef.current = next;
    setVoiceReplies(next);
    if (next) {
      setVoiceStatus("New Mark replies will be read aloud.");
    } else {
      window.speechSynthesis.cancel();
      setVoiceStatus("Spoken replies are off.");
    }
  }

  function speakAssistantReply(text: string) {
    if (!voiceRepliesRef.current || !speechOutputAvailable) return;
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = navigator.language || "en-US";
    utterance.onstart = () => setVoiceStatus("Mark is speaking…");
    utterance.onend = () => setVoiceStatus("Voice reply finished.");
    utterance.onerror = () => setVoiceStatus("Voice playback stopped. The written reply is still available.");
    window.speechSynthesis.speak(utterance);
  }

  const loadWorkspace = useCallback(async (activeSession: Session) => {
    const endpointList: Array<[keyof WorkspaceData, string]> = [
      ["tasks", "/v1/tasks"], ["capabilities", `/v1/capabilities/${activeSession.deviceId}`], ["tools", "/v1/tools"],
      ["integrations", "/v1/integrations"], ["documents", "/v1/knowledge/documents"], ["metrics", "/v1/analytics/metrics"],
      ["routines", "/v1/routines"], ["approvals", "/v1/approvals/pending"], ["handoffs", "/v1/handoff"],
      ["security", "/v1/vision/security-checks"], ["connectedDevices", "/v1/connected/devices"], ["authDevices", "/v1/auth/devices"],
      ["health", "/v1/observability/health"], ["alerts", "/v1/observability/alerts"],
    ];
    const entries = await Promise.all(endpointList.map(async ([key, path]) => {
      try { return [key, await markApi.request<any>(path)] as const; }
      catch (err) { return [key, { __error: err instanceof Error ? err.message : "Unavailable" }] as const; }
    }));
    const listFields: Record<string, string> = {
      tasks: "tasks", capabilities: "capabilities", tools: "tools", integrations: "integrations", documents: "documents",
      metrics: "metrics", routines: "routines", approvals: "pending", handoffs: "handoffs", security: "modes",
      connectedDevices: "devices", authDevices: "devices", health: "health", alerts: "alerts",
    };
    setData(previous => {
      const next = { ...previous };
      for (const [key, result] of entries) {
        const field = listFields[key];
        if (Array.isArray(result[field])) (next as any)[key] = result[field];
      }
      return next;
    });
  }, []);

  useEffect(() => {
    markApi.onUnauthorized = () => { setSession(null); setData(EMPTY_DATA); };
    let alive = true;
    (async () => {
      try {
        const health = await markApi.request<any>("/health/ready");
        if (alive) setApiState(health.status === "ready" ? "ready" : "offline");
      } catch { if (alive) setApiState("offline"); }
      try {
        const restored = await markApi.request<Session>("/v1/auth/session");
        if (alive) {
          markApi.acceptAuth(restored);
          setSession(restored);
          const email = (restored as any).email;
          if (email) localStorage.setItem(deviceKey(email), restored.deviceId);
        }
      } catch { /* Signed-out state is handled by the auth screen. */ }
      finally { if (alive) setCheckingSession(false); }
    })();
    return () => { alive = false; markApi.onUnauthorized = undefined; };
  }, [loadWorkspace]);

  useEffect(() => {
    if (!session) return;
    void loadWorkspace(session);
  }, [session, loadWorkspace]);

  useEffect(() => {
    const node = messageEndRef.current;
    if (node?.parentElement) node.parentElement.scrollTop = node.parentElement.scrollHeight;
  }, [messages, busy]);

  useEffect(() => {
    if (session && section === "Assistant") return;
    cancelVoiceInput();
    if (speechOutputAvailable) window.speechSynthesis.cancel();
    if (!session) { voiceRepliesRef.current = false; setVoiceReplies(false); }
  }, [session, section]);

  useEffect(() => () => {
    const recognition = recognitionRef.current;
    if (recognition) {
      recognition.onstart = null;
      recognition.onresult = null;
      recognition.onerror = null;
      recognition.onend = null;
      try { recognition.abort(); } catch { /* The browser may already have stopped listening. */ }
    }
    if (typeof window !== "undefined" && typeof window.speechSynthesis !== "undefined") window.speechSynthesis.cancel();
  }, []);

  async function logout() {
    cancelVoiceInput();
    if (speechOutputAvailable) window.speechSynthesis.cancel();
    voiceRepliesRef.current = false;
    setVoiceReplies(false);
    try { await markApi.request("/v1/auth/logout", { method: "POST", body: JSON.stringify({ refreshToken: markApi.refreshForLogout() }) }); } catch { /* Clear local state even if the API is unreachable. */ }
    markApi.clearAuth();
    setSession(null); setData(EMPTY_DATA); setMessages([]); setCurrentTask(null); setConfirmation(null);
    conversationIdRef.current = undefined;
  }

  async function sendMessage(text = draft) {
    const value = text.trim();
    if (!value || !session || busy) return;
    const userMessage: Message = { id: crypto.randomUUID(), role: "user", content: value, createdAt: new Date().toISOString() };
    setMessages(previous => [...previous, userMessage]);
    setDraft(""); setBusy(true); setNotice(""); setVoiceStatus("");
    try {
      const result = await markApi.request<any>("/v1/conversation", {
        method: "POST", body: JSON.stringify({ text: value, conversationId: conversationIdRef.current }),
      });
      conversationIdRef.current = result.conversationId || conversationIdRef.current;
      if (result.task) { setCurrentTask(result.task); setData(prev => ({ ...prev, tasks: [result.task, ...prev.tasks.filter(t => t.id !== result.task.id)] })); }
      if (result.confirmationCard) setConfirmation(result.confirmationCard);
      const answer = result.assistantMessage || "The request was received, but the API returned no assistant message.";
      setMessages(previous => [...previous, { id: crypto.randomUUID(), role: "assistant", content: answer, createdAt: new Date().toISOString() }]);
      speakAssistantReply(answer);
      if (result.stepResults?.length) setNotice(`Task updated · ${result.stepResults.length} execution result${result.stepResults.length === 1 ? "" : "s"}`);
      await loadWorkspace(session);
    } catch (err) { setNotice(err instanceof Error ? err.message : "Message could not be sent"); }
    finally { setBusy(false); }
  }

  async function runAction(path: string, body?: unknown) {
    setBusy(true); setNotice("");
    try {
      const result = await markApi.request<any>(path, { method: "POST", ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (result.task) setCurrentTask(result.task);
      await loadWorkspace(session!);
      return result;
    } catch (err) { setNotice(err instanceof Error ? err.message : "Action failed"); return null; }
    finally { setBusy(false); }
  }

  async function cancelTask(task: any) {
    if (!task?.id) return;
    const result = await runAction(`/v1/tasks/${task.id}/cancel`);
    if (result?.task) { setCurrentTask(result.task); setConfirmation(null); }
  }
  async function confirmTask(task: any) {
    if (!task?.id) return;
    const result = await runAction(`/v1/tasks/${task.id}/confirm`);
    if (result?.task) { setCurrentTask(result.task); setConfirmation(null); }
  }
  async function executeTask(task: any) {
    if (!task?.id) return;
    const result = await runAction(`/v1/tasks/${task.id}/execute`);
    if (result?.task) { setCurrentTask(result.task); if (result.task.pendingConfirmation) setConfirmation(result.task.pendingConfirmation); }
  }

  async function retrieveKnowledge(event: FormEvent) {
    event.preventDefault();
    if (!knowledgeQuery.trim()) return;
    setBusy(true);
    try {
      const result = await markApi.request<any>("/v1/knowledge/retrieve", { method: "POST", body: JSON.stringify({ query: knowledgeQuery.trim(), limit: 5 }) });
      setKnowledgeResults(result.results || []);
    } catch (err) { setNotice(err instanceof Error ? err.message : "Search failed"); }
    finally { setBusy(false); }
  }

  async function ingestDocument(event: FormEvent) {
    event.preventDefault();
    if (!ingestForm.title.trim() || !ingestForm.content.trim()) return;
    setBusy(true);
    try {
      await markApi.request("/v1/knowledge/ingest", { method: "POST", body: JSON.stringify({ ...ingestForm, contentType: "text", idempotencyKey: idempotencyKey() }) });
      setIngestForm({ title: "", source: "web", content: "" });
      await loadWorkspace(session!);
      setNotice("Document added to your knowledge base.");
    } catch (err) { setNotice(err instanceof Error ? err.message : "Document could not be added"); }
    finally { setBusy(false); }
  }

  async function connectIntegration(event: FormEvent) {
    event.preventDefault();
    const popup = window.open("about:blank", "_blank");
    setBusy(true); setNotice("");
    try {
      const result = await markApi.request<OAuthState>("/v1/integrations/connect", { method: "POST", body: JSON.stringify({ provider: integrationProvider, redirectUri: `${window.location.origin}/auth/callback` }) });
      setOAuth(result); setOAuthCode(""); setOAuthVerifier("");
      const authUrl = new URL(result.authUrl);
      if (authUrl.protocol !== "https:") throw new Error("The integration returned an insecure authorization URL.");
      if (popup) popup.location.href = authUrl.toString();
      else window.open(authUrl.toString(), "_blank", "noopener,noreferrer");
    } catch (err) { popup?.close(); setNotice(err instanceof Error ? err.message : "Could not start integration authorization"); }
    finally { setBusy(false); }
  }

  async function completeOAuth(event: FormEvent) {
    event.preventDefault();
    if (!oauth) return;
    const result = await runAction("/v1/integrations/complete", { provider: oauth.provider, state: oauth.state, code: oauthCode.trim(), codeVerifier: oauthVerifier.trim() || undefined });
    if (result?.connected) { setOAuth(null); setNotice(`Connected ${oauth.provider}.`); }
  }

  async function searchSecurityAction(path: string, message: string) {
    if (!window.confirm(message)) return;
    await runAction(path);
  }

  function renderCards(items: any[], title: (item: any) => string, subtitle: (item: any) => string, empty: string) {
    if (!items.length) return <EmptyState text={empty} />;
    return <div className="data-list">{items.map((item, index) => <article className="data-row" key={item.id || item.actionId || item.provider || item.service || index}>
      <div className="data-row-main"><strong>{title(item)}</strong><span>{subtitle(item)}</span></div>
      <span className="data-row-meta">{item.status || item.state || item.severity || ""}</span>
    </article>)}</div>;
  }

  function renderPage() {
    switch (section) {
      case "Assistant": return <div className="assistant-view integrated-assistant">
        <div className={`assistant-scroll ${messages.length ? "has-messages" : ""}`}>
          {messages.length === 0 ? <div className="conversation-frame">
            <div className="eyebrow"><span className="eyebrow-line" /> YOUR PERSONAL AI <span className="eyebrow-line" /></div>
            <h1>Good to see you<span className="title-period">.</span></h1>
            <p className="intro-copy">A quieter way to get things done.<br className="desktop-break" /> What would you like help with?</p>
            <div className="wave-stage" aria-hidden="true"><Waves lineColor="#e8e8e8" accentColor="#fff" backgroundColor="transparent" spacing={8} lineWidth={0.8} amplitude={28} scale={0.9} twist={0.8} speed={0.42} variation={4} mouseInteraction mouseRadius={130} mouseStrength={0.45} clickRipple={false} intro={false} fade={0.48} opacity={0.48} className="hero-waves" /><div className="wave-center"><span className="wave-mark">M</span></div></div>
            <div className="suggestion-list" aria-label="Suggested prompts">{prompts.map((prompt, index) => <button className="suggestion" key={prompt} onClick={() => setDraft(prompt)}><span className="suggestion-index">0{index + 1}</span><span>{prompt}</span><span className="suggestion-arrow">↗</span></button>)}</div>
          </div> : <div className="message-list">{messages.map(message => <div className={`chat-message chat-${message.role}`} key={message.id}><div className="chat-avatar">{message.role === "user" ? "Y" : "M"}</div><div className="chat-content"><span className="chat-label">{message.role === "user" ? "You" : "Mark"}</span><div className="chat-bubble">{message.content}</div><time>{formatDate(message.createdAt)}</time></div></div>)}{busy && <div className="chat-message chat-assistant"><div className="chat-avatar">M</div><div className="chat-content"><span className="chat-label">Mark</span><div className="chat-bubble thinking-dots">Working on your request…</div></div></div>}<div ref={messageEndRef} /></div>}
        </div>
        {confirmation && <div className="confirmation-strip"><div><strong>Confirmation required</strong><span>{confirmation.action || currentTask?.goal || "A consequential action is waiting for your approval."} · {confirmation.consequence || confirmation.risk || "Review before continuing."}</span></div><button className="button-light" onClick={() => confirmTask(currentTask)} disabled={busy}>Confirm action</button><button className="button-quiet" onClick={() => cancelTask(currentTask)} disabled={busy}>Deny</button></div>}
        {notice && <div className="inline-notice" role="status">{notice}<button onClick={() => setNotice("")} aria-label="Dismiss message">×</button></div>}
        <form className="composer-wrap app-composer" onSubmit={event => { event.preventDefault(); if (voiceInputState === "idle") void sendMessage(); }}>
          <label className="sr-only" htmlFor="message-composer">Message Mark</label><textarea id="message-composer" value={draft} onChange={event => setDraft(event.target.value)} placeholder="Ask Mark anything…" rows={2} onKeyDown={event => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); if (voiceInputState === "idle") void sendMessage(); } }} />
          <div className="composer-tools">
            <span className="composer-hint voice-hint">↵ to send <span>·</span> shift + ↵ for a new line</span>
            <div className="voice-composer-actions">
              <button type="button" className={`voice-reply-toggle ${voiceReplies ? "is-on" : ""}`} aria-pressed={voiceReplies} disabled={!speechOutputAvailable} title={speechOutputAvailable ? "Read Mark's new replies aloud" : "Spoken replies are unavailable in this browser"} onClick={toggleVoiceReplies}>Read replies · {speechOutputAvailable ? (voiceReplies ? "On" : "Off") : "Unavailable"}</button>
              <button type="button" className={`voice-input-button ${voiceInputState === "listening" ? "is-listening" : ""}`} aria-label={voiceInputState === "idle" ? "Speak a message" : "Stop listening"} aria-pressed={voiceInputState !== "idle"} disabled={busy && voiceInputState === "idle"} onClick={toggleVoiceInput}>{voiceInputState === "idle" ? "Talk" : voiceInputState === "starting" ? "Starting…" : voiceInputState === "stopping" ? "Finishing…" : "Stop"}</button>
              <button className="send-button" aria-label="Send message" disabled={busy || !draft.trim() || voiceInputState !== "idle"}>{busy ? "…" : "↑"}</button>
            </div>
          </div>
          {voiceStatus && <div className="voice-status" role="status" aria-live="polite">{voiceStatus}</div>}
          <p className="voice-privacy-note">Voice recognition is browser-provided; audio may be processed by your browser’s speech service.</p>
        </form>
      </div>;
      case "Tasks": return <Page title="Tasks" subtitle="Review plans, run steps, and stop work in progress.">
        {renderCards(data.tasks, task => task.goal || "Untitled task", task => `Created ${formatDate(task.createdAt)} · ${task.state || "unknown state"}`, "No tasks yet.")}
        {!!data.tasks.length && <div className="task-detail-list">{data.tasks.map(task => <article className="detail-card" key={task.id}><div className="detail-head"><div><span className="micro-label">TASK · {task.state}</span><h3>{task.goal}</h3></div><span className="state-pill">{task.state?.replaceAll("_", " ")}</span></div>{task.error && <p className="error-text">{task.error}</p>}<div className="plan-list">{(task.plan || []).map((step: any) => <div className="plan-row" key={step.step}><span>{String(step.step).padStart(2,"0")}</span><p>{step.action}</p><small>{step.risk}</small></div>)}</div><div className="action-row">{task.state === "waiting_for_confirmation" && <button className="button-light" disabled={busy} onClick={() => confirmTask(task)}>Confirm planned action</button>}{["planned","executing"].includes(task.state) && <button className="button-light" disabled={busy} onClick={() => executeTask(task)}>Run next step</button>}{!["succeeded","cancelled","failed","rejected"].includes(task.state) && <button className="button-quiet" disabled={busy} onClick={() => cancelTask(task)}>Cancel task</button>}</div></article>)}</div>}
      </Page>;
      case "Capabilities": return <Page title="Capabilities" subtitle="Tools and permissions available to this browser session."><SectionLabel>Device capabilities</SectionLabel>{renderCards(data.capabilities, item => item.capability || "Capability", item => item.available ? "Available on this device" : "Unavailable", "No capabilities reported.")}<SectionLabel>Registered tools</SectionLabel>{renderCards(data.tools, item => item.name || item.id || "Tool", item => `${item.description || ""}${item.risk ? ` · ${item.risk} risk` : ""}`, "No tools returned by the API.")}</Page>;
      case "Integrations": return <Page title="Integrations" subtitle="Connect services through the API’s OAuth flow.">
        <SectionLabel>Connect a provider</SectionLabel><form className="inline-form" onSubmit={connectIntegration}><label htmlFor="provider">Provider</label><select id="provider" value={integrationProvider} onChange={e => setIntegrationProvider(e.target.value)}>{["email","calendar","contacts","files","browser"].map(provider => <option key={provider}>{provider}</option>)}</select><button className="button-light" disabled={busy}>Start authorization</button></form>
        {oauth && <article className="detail-card oauth-card"><div className="detail-head"><div><span className="micro-label">OAUTH · {oauth.provider}</span><h3>Finish authorization</h3></div><button className="button-quiet" onClick={() => setOAuth(null)}>Dismiss</button></div><p className="muted-copy">A provider tab was opened. Paste its returned authorization code below. The API stored the PKCE verifier for this login flow.</p><code className="state-code">state: {oauth.state}</code><form className="oauth-form" onSubmit={completeOAuth}><label>Authorization code<input required value={oauthCode} onChange={e => setOAuthCode(e.target.value)} /></label><label>Code verifier <span className="optional-label">only if the provider supplies one</span><input value={oauthVerifier} onChange={e => setOAuthVerifier(e.target.value)} /></label><button className="button-light" disabled={busy}>Complete connection</button></form></article>}
        <SectionLabel>Connected services</SectionLabel>{data.integrations.length ? <div className="data-list">{data.integrations.map(item => <article className="data-row" key={item.integrationId || item.provider}><div className="data-row-main"><strong>{item.provider}</strong><span>{item.status} · {Array.isArray(item.scopes) ? item.scopes.join(", ") : ""} · connected {formatDate(item.connectedAt)}</span></div><button className="button-quiet" onClick={async () => { if (window.confirm(`Disconnect ${item.provider}?`)) { await runAction(`/v1/integrations/${encodeURIComponent(item.provider)}/disconnect`); } }}>Disconnect</button></article>)}</div> : <EmptyState text="No connected integrations." />}
      </Page>;
      case "Knowledge": return <Page title="Knowledge" subtitle="Add text sources and retrieve relevant passages from your saved documents.">
        <SectionLabel>Add a text source</SectionLabel><form className="stack-form" onSubmit={ingestDocument}><label>Title<input required value={ingestForm.title} onChange={e => setIngestForm(f => ({ ...f, title: e.target.value }))} placeholder="Document title" /></label><label>Source<input required value={ingestForm.source} onChange={e => setIngestForm(f => ({ ...f, source: e.target.value }))} /></label><label>Content<textarea required rows={4} value={ingestForm.content} onChange={e => setIngestForm(f => ({ ...f, content: e.target.value }))} placeholder="Paste text to add to your knowledge base" /></label><button className="button-light" disabled={busy}>Add document</button></form>
        <SectionLabel>Search knowledge</SectionLabel><form className="inline-form search-form" onSubmit={retrieveKnowledge}><input value={knowledgeQuery} onChange={e => setKnowledgeQuery(e.target.value)} placeholder="Search your documents…" /><button className="button-light" disabled={busy || !knowledgeQuery.trim()}>Search</button></form>{knowledgeResults.length ? renderCards(knowledgeResults, item => item.title || "Document passage", item => `${typeof item.score === "number" ? `Score ${item.score.toFixed(2)} · ` : ""}${item.text || item.sourceLink || ""}`, "No search results.") : null}
        <SectionLabel>Ingested documents</SectionLabel>{renderCards(data.documents, item => item.title || item.source || "Untitled document", item => `${item.contentType || "text"} · added ${formatDate(item.createdAt)}`, "No documents ingested.")}
      </Page>;
      case "Analytics": return <Page title="Analytics" subtitle="Metrics registered for your account.">{renderCards(data.metrics, item => item.name || "Metric", item => `${item.formula || ""} · ${item.unit || ""} · ${item.source || ""}`, "No metrics defined.")}</Page>;
      case "Approvals": return <Page title="Approvals" subtitle="Decide on actions that need your explicit approval.">{data.approvals.length ? <div className="data-list">{data.approvals.map(item => <article className="detail-card approval-card" key={item.actionId}><div className="detail-head"><div><span className="micro-label">{item.risk || "ACTION"} · requested {formatDate(item.requestedAt)}</span><h3>{item.action}</h3></div><span className="state-pill">Pending</span></div><p>{item.consequence || "Review this action before deciding."}</p><div className="action-row"><button className="button-light" disabled={busy} onClick={() => { if (window.confirm(`Approve this action: ${item.action}?`)) void runAction(`/v1/approvals/${item.actionId}/decide`, { decision: "approved" }); }}>Approve</button><button className="button-quiet" disabled={busy} onClick={() => void runAction(`/v1/approvals/${item.actionId}/decide`, { decision: "rejected" })}>Reject</button></div></article>)}</div> : <EmptyState text="No pending approvals." />}</Page>;
      case "Routines": return <Page title="Routines" subtitle="Manage the pre-authorized routines for this account.">{data.routines.length ? <div className="data-list">{data.routines.map(item => <article className="detail-card" key={item.id}><div className="detail-head"><div><span className="micro-label">{item.enabled ? "ENABLED" : "DISABLED"} · {item.confirmationPolicy || "consequential"}</span><h3>{item.name}</h3></div><span className="state-pill">{item.steps?.length || 0} steps</span></div><p>{item.description || "No description provided."}</p><div className="action-row">{item.enabled ? <button className="button-quiet" disabled={busy} onClick={() => void runAction(`/v1/routines/${item.id}/disable`)}>Disable</button> : <button className="button-light" disabled={busy} onClick={() => void runAction(`/v1/routines/${item.id}/enable`)}>Enable</button>}<button className="button-quiet danger-text" disabled={busy || !item.killSwitch} onClick={() => { if (window.confirm(`Permanently stop routine “${item.name}”?`)) void runAction(`/v1/routines/${item.id}/kill`); }}>Kill switch</button></div></article>)}</div> : <EmptyState text="No routines." />}</Page>;
      case "Handoff": return <Page title="Human handoff" subtitle="Track work that has been escalated for human review.">{renderCards(data.handoffs, item => item.goal || "Handoff", item => `${item.reason || ""} · ${item.resolved ? "resolved" : "open"} · ${formatDate(item.createdAt)}`, "No handoffs.")}</Page>;
      case "Devices": return <Page title="Devices" subtitle="Trusted sign-in devices and connected endpoints."><SectionLabel>Trusted browser devices</SectionLabel>{data.authDevices.length ? <div className="data-list">{data.authDevices.map(item => <article className="data-row" key={item.id}><div className="data-row-main"><strong>{item.platform || "Device"}{item.id === session?.deviceId ? " · This browser" : ""}</strong><span>{item.trusted ? "Trusted" : "Awaiting pairing"} · last active {formatDate(item.lastSeenAt)}</span><code>{item.id}</code></div>{item.id !== session?.deviceId && <button className="button-quiet danger-text" onClick={() => { if (window.confirm("Revoke this trusted device and its sessions?")) void markApi.request(`/v1/auth/devices/${item.id}`, { method: "DELETE" }).then(() => loadWorkspace(session!)).catch((e: unknown) => setNotice(e instanceof Error ? e.message : "Device could not be revoked")); }}>Revoke</button>}</article>)}</div> : <EmptyState text="No trusted devices returned." />}<SectionLabel>Connected devices</SectionLabel>{data.connectedDevices.length ? <div className="data-list">{data.connectedDevices.map(item => <article className="data-row" key={item.id}><div className="data-row-main"><strong>{item.type || "Device"}</strong><span>{item.online ? "Online" : "Offline"} · {item.emergencyStop ? "Emergency stop active" : "Normal"}</span></div><button className="button-quiet danger-text" onClick={() => { if (window.confirm(`Send emergency stop to ${item.type || "this device"}?`)) void runAction(`/v1/connected/devices/${item.id}/emergency-stop`); }}>Emergency stop</button></article>)}</div> : <EmptyState text="No connected devices." />}</Page>;
      case "Security": return <Page title="Security" subtitle="Local-first security check modes for connected devices.">{data.security.length ? <div className="data-list">{data.security.map(item => <article className="detail-card" key={item.id}><div className="detail-head"><div><span className="micro-label">SECURITY CHECK</span><h3>{item.active ? "Active" : "Stopped"}</h3></div><span className="state-pill">{item.durationMinutes} min</span></div><p>{item.localFirst ? "Local-first processing" : "Remote processing may be used"} · device {item.deviceId}</p>{item.active ? <button className="button-quiet" disabled={busy} onClick={() => void runAction(`/v1/vision/security-check/${item.id}/stop`)}>Stop check</button> : <button className="button-light" disabled={busy} onClick={() => void runAction("/v1/vision/security-check/start", { deviceId: item.deviceId, durationMinutes: 30 })}>Start 30-minute check</button>}</article>)}</div> : <EmptyState text="No security checks." />}</Page>;
      case "Observability": return <Page title="Observability" subtitle="Health checks and alerts returned by the Mark API."><SectionLabel>Service health</SectionLabel>{renderCards(data.health, item => item.service || "Service", item => `${item.status || "unknown"} · ${item.latencyMs ?? "—"} ms`, "No health checks.")}<SectionLabel>Alerts</SectionLabel>{renderCards(data.alerts, item => `${String(item.severity || "info").toUpperCase()} · ${item.rule || "Alert"}`, item => `${item.message || ""} · ${formatDate(item.createdAt)}`, "No alerts.")}</Page>;
    }
  }

  if (passwordResetMode) return <PasswordResetScreen
    initialMode={passwordResetMode}
    onCancel={() => setPasswordResetMode(null)}
    onComplete={() => { markApi.clearAuth(); setSession(null); setData(EMPTY_DATA); setPasswordResetMode(null); }}
  />;
  if (checkingSession) return <div className="boot-screen"><span className="brand-wordmark">MARK</span><p>Restoring your secure session…</p></div>;
  if (!session) return <AuthScreen onAuthenticated={active => { setSession(active); setApiState("ready"); }} onForgotPassword={() => setPasswordResetMode("forgot")} />;

  return <main className="app-shell">
    <aside className={`sidebar ${mobileNav ? "sidebar-open" : ""}`} aria-label="Main navigation">
      <div className="brand-row"><span className="brand-wordmark">MARK</span><span className="brand-edition">PERSONAL OS</span><button className="mobile-close" onClick={() => setMobileNav(false)} aria-label="Close navigation">×</button></div>
      <div className="workspace-switcher"><span className="workspace-monogram">M</span><span className="workspace-copy"><strong>My workspace</strong><small>{session.accountId ? "Account connected" : "Personal"}</small></span><span className="workspace-chevron">⌄</span></div>
      <nav className="nav-list">{navigation.map(item => <div key={item.name}>{item.group && <div className="nav-group-label">{item.group}</div>}<button className={`nav-item ${section === item.name ? "nav-item-active" : ""}`} onClick={() => { setSection(item.name); setMobileNav(false); }} aria-current={section === item.name ? "page" : undefined}><span className="nav-glyph" aria-hidden="true">{item.glyph}</span><span>{item.name}</span>{item.name === "Approvals" && data.approvals.length > 0 && <span className="nav-count">{data.approvals.length}</span>}</button></div>)}</nav>
      <div className="sidebar-bottom"><div className="safety-note"><span className="safety-icon">◈</span><span><strong>Safety is built in</strong><small>Actions with impact ask first.</small></span></div><button className="profile-button" onClick={() => setSection("Devices")}><span className="profile-avatar">{(session.userId || "M").slice(0,1).toUpperCase()}</span><span><strong>{session.userId.slice(0, 12)}…</strong><small>Trusted browser session</small></span><span className="profile-menu">···</span></button></div>
    </aside>
    {mobileNav && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    <section className="main-column">
      <header className="topbar"><div className="topbar-leading"><button className="mobile-menu" onClick={() => setMobileNav(true)} aria-label="Open navigation"><span /><span /></button><span className="breadcrumb">Workspace <span>/</span> <strong>{section}</strong></span></div><div className="topbar-actions"><div className={`api-status api-${apiState}`}><i />{apiState === "checking" ? "Checking API" : apiState === "ready" ? "API online" : "API unavailable"}</div><button className="icon-button" aria-label="Refresh workspace" title="Refresh workspace" onClick={() => void loadWorkspace(session)}>↻</button><button className="sign-in-button" onClick={() => void logout()}>Sign out</button></div></header>
      <div className="workspace-view">{renderPage()}</div>
      {notice && section !== "Assistant" && <div className="toast-notice" role="status">{notice}<button onClick={() => setNotice("")} aria-label="Dismiss">×</button></div>}
    </section>
  </main>;
}

function Page({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return <main className="feature-page"><div className="page-heading"><div className="placeholder-kicker">MARK / WORKSPACE</div><h1>{title}<span className="title-period">.</span></h1><p>{subtitle}</p></div>{children}</main>;
}
function SectionLabel({ children }: { children: ReactNode }) { return <h2 className="section-label">{children}</h2>; }
function EmptyState({ text }: { text: string }) { return <div className="empty-state">{text}</div>; }
