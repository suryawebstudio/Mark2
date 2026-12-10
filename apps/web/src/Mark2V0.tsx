import { useEffect, useState } from "react";
import Waves from "./components/reactbits/Waves.tsx";

type Section = "Assistant" | "Tasks" | "Integrations" | "Knowledge" | "Approvals" | "Routines" | "Devices" | "Security" | "Observability";

const sections: Array<{ name: Section; glyph: string; group?: string }> = [
  { name: "Assistant", glyph: "⌘", group: "WORKSPACE" },
  { name: "Tasks", glyph: "▤" },
  { name: "Integrations", glyph: "⌘" },
  { name: "Knowledge", glyph: "⌑", group: "MANAGE" },
  { name: "Approvals", glyph: "✓" },
  { name: "Routines", glyph: "↻" },
  { name: "Devices", glyph: "▣", group: "SYSTEM" },
  { name: "Security", glyph: "◇" },
  { name: "Observability", glyph: "⌁" },
];

const suggestions = [
  "What needs my attention today?",
  "Find something in my knowledge base",
  "Review my connected services",
];

export default function Mark2V0() {
  const [section, setSection] = useState<Section>("Assistant");
  const [draft, setDraft] = useState("");
  const [apiState, setApiState] = useState<"checking" | "ready" | "offline">("checking");
  const [mobileNav, setMobileNav] = useState(false);

  useEffect(() => {
    const env = (import.meta as ImportMeta & { env?: { VITE_API_BASE_URL?: string } }).env;
    const base = (env?.VITE_API_BASE_URL || "/api").replace(/\/$/, "");
    fetch(`${base}/health/ready`, { headers: { Accept: "application/json" } })
      .then((response) => setApiState(response.ok ? "ready" : "offline"))
      .catch(() => setApiState("offline"));
  }, []);

  return (
    <main className="app-shell">
      <aside className={`sidebar ${mobileNav ? "sidebar-open" : ""}`} aria-label="Main navigation">
        <div className="brand-row">
          <span className="brand-wordmark">MARK</span>
          <span className="brand-edition">PERSONAL OS</span>
          <button className="mobile-close" onClick={() => setMobileNav(false)} aria-label="Close navigation">×</button>
        </div>

        <button className="workspace-switcher" aria-label="Current workspace">
          <span className="workspace-monogram">M</span>
          <span className="workspace-copy"><strong>My workspace</strong><small>Personal</small></span>
          <span className="workspace-chevron">⌄</span>
        </button>

        <nav className="nav-list">
          {sections.map((item) => (
            <div key={item.name}>
              {item.group && <div className="nav-group-label">{item.group}</div>}
              <button
                className={`nav-item ${section === item.name ? "nav-item-active" : ""}`}
                onClick={() => { setSection(item.name); setMobileNav(false); }}
                aria-current={section === item.name ? "page" : undefined}
              >
                <span className="nav-glyph" aria-hidden="true">{item.glyph}</span>
                <span>{item.name}</span>
                {item.name === "Approvals" && <span className="nav-indicator" aria-label="Pending approvals" />}
              </button>
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="safety-note"><span className="safety-icon">◈</span><span><strong>Safety is built in</strong><small>Actions with impact ask first.</small></span></div>
          <button className="profile-button"><span className="profile-avatar">M</span><span><strong>My account</strong><small>Sign in to sync your workspace</small></span><span className="profile-menu">···</span></button>
        </div>
      </aside>

      {mobileNav && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}

      <section className="main-column">
        <header className="topbar">
          <div className="topbar-leading">
            <button className="mobile-menu" onClick={() => setMobileNav(true)} aria-label="Open navigation"><span></span><span></span></button>
            <span className="breadcrumb">Workspace <span>/</span> <strong>{section}</strong></span>
          </div>
          <div className="topbar-actions">
            <div className={`api-status api-${apiState}`}><i />{apiState === "checking" ? "Checking API" : apiState === "ready" ? "API online" : "API not connected"}</div>
            <button className="icon-button" aria-label="Open settings" title="Settings">⚙</button>
            <button className="sign-in-button">Sign in</button>
          </div>
        </header>

        {section === "Assistant" ? (
          <div className="assistant-view">
            <div className="assistant-scroll">
              <div className="conversation-frame">
                <div className="eyebrow"><span className="eyebrow-line" /> YOUR PERSONAL AI <span className="eyebrow-line" /></div>
                <h1>Good to see you<span className="title-period">.</span></h1>
                <p className="intro-copy">A quieter way to get things done.<br className="desktop-break" /> What would you like help with?</p>

                <div className="wave-stage" aria-hidden="true">
                  <Waves
                    lineColor="#e8e8e8"
                    accentColor="#ffffff"
                    backgroundColor="transparent"
                    spacing={8}
                    lineWidth={0.8}
                    amplitude={28}
                    scale={0.9}
                    twist={0.8}
                    speed={0.42}
                    variation={4}
                    mouseInteraction
                    mouseRadius={130}
                    mouseStrength={0.45}
                    clickRipple={false}
                    intro={false}
                    fade={0.48}
                    opacity={0.48}
                    className="hero-waves"
                  />
                  <div className="wave-center"><span className="wave-mark">M</span></div>
                </div>

                <div className="suggestion-list" aria-label="Suggested prompts">
                  {suggestions.map((suggestion, index) => (
                    <button key={suggestion} className="suggestion" onClick={() => setDraft(suggestion)}>
                      <span className="suggestion-index">0{index + 1}</span>
                      <span>{suggestion}</span>
                      <span className="suggestion-arrow">↗</span>
                    </button>
                  ))}
                </div>

                <div className="composer-wrap">
                  <label className="sr-only" htmlFor="message-composer">Message Mark</label>
                  <textarea
                    id="message-composer"
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    placeholder="Ask Mark anything…"
                    rows={1}
                    onKeyDown={(event) => { if (event.key === "Enter" && !event.shiftKey) event.preventDefault(); }}
                  />
                  <div className="composer-tools">
                    <span className="composer-hint">↵ to send <span>·</span> shift + ↵ for new line</span>
                    <button className="send-button" aria-label="Send message" disabled={!draft.trim()} title="Conversation wiring comes in the next pass">↑</button>
                  </div>
                </div>
                <p className="draft-note">First-look preview · conversation and sign-in wiring follows this design checkpoint</p>
              </div>
            </div>
          </div>
        ) : (
          <div className="section-placeholder">
            <div className="placeholder-kicker">MARK / {section.toUpperCase()}</div>
            <div className="placeholder-rule" />
            <h1>{section}<span className="title-period">.</span></h1>
            <p>This workspace view will connect to Mark’s existing {section.toLowerCase()} API.</p>
            <button className="back-to-assistant" onClick={() => setSection("Assistant")}>Return to assistant <span>→</span></button>
          </div>
        )}
      </section>
    </main>
  );
}
