import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import Waves from "./components/reactbits/Waves.tsx";
import { markApi } from "./api-client.ts";
import "./auth.css";

type ResetMode = "forgot" | "reset";

export function readPasswordResetToken(): string {
  if (typeof window === "undefined" || !window.location.hash.startsWith("#reset-password?")) return "";
  const query = window.location.hash.slice("#reset-password?".length);
  return new URLSearchParams(query).get("token") ?? "";
}

export function hasPasswordResetLink(): boolean {
  return readPasswordResetToken().length > 0;
}

function PasswordField({
  id,
  label,
  value,
  onChange,
  visible,
  onToggle,
  placeholder = "At least 8 characters",
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  visible: boolean;
  onToggle: () => void;
  placeholder?: string;
}) {
  return <>
    <label htmlFor={id}>{label}</label>
    <div className="auth-password-field">
      <input id={id} type={visible ? "text" : "password"} autoComplete="new-password" minLength={8} maxLength={128} required value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder} />
      <button className="auth-password-toggle" type="button" aria-label={visible ? "Hide password" : "Show password"} aria-pressed={visible} onClick={onToggle}>{visible ? "Hide" : "Show"}</button>
    </div>
  </>;
}

export default function PasswordResetScreen({
  initialMode,
  onCancel,
  onComplete,
}: {
  initialMode: ResetMode;
  onCancel: () => void;
  onComplete: () => void;
}) {
  const [mode, setMode] = useState<ResetMode>(initialMode);
  const [token, setToken] = useState(readPasswordResetToken);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [completed, setCompleted] = useState(false);

  useEffect(() => {
    if (token && window.location.hash.startsWith("#reset-password?")) {
      window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
    }
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setSuccess("");
    setBusy(true);
    try {
      if (mode === "forgot") {
        await markApi.request("/v1/auth/forgot-password", {
          method: "POST",
          body: JSON.stringify({ email }),
        });
        setSuccess("If an account with that email exists, reset instructions will be sent shortly.");
        return;
      }

      if (!token) throw new Error("This reset link is invalid. Request a new one.");
      if (password !== confirmPassword) throw new Error("The passwords do not match.");
      await markApi.request("/v1/auth/reset-password", {
        method: "POST",
        body: JSON.stringify({ token, password }),
      });
      markApi.clearAuth();
      setPassword("");
      setConfirmPassword("");
      setSuccess("Your password has been updated. Sign in with your new password.");
      setCompleted(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Password reset failed");
    } finally {
      setBusy(false);
    }
  }

  const title = mode === "forgot" ? "Reset your password" : "Choose a new password";
  const copy = mode === "forgot"
    ? "Enter your account email and we’ll send a reset link if it exists."
    : "The reset link is single-use and expires in 30 minutes.";

  return <main className="auth-page">
    <div className="auth-waves" aria-hidden="true"><Waves lineColor="#dadeda" accentColor="#fff" backgroundColor="transparent" spacing={9} lineWidth={0.65} amplitude={26} scale={0.8} twist={0.7} speed={0.35} variation={4} mouseInteraction={false} clickRipple={false} intro={false} fade={0.65} opacity={0.34} className="hero-waves" /></div>
    <a className="auth-brand" href="/"><span>MARK</span><small>PERSONAL OS</small></a>
    <section className="auth-card">
      <div className="eyebrow"><span className="eyebrow-line" /> PRIVATE WORKSPACE <span className="eyebrow-line" /></div>
      <h1>{title}<span className="title-period">.</span></h1>
      <p className="auth-copy">{copy}</p>
      {completed ? <>
        <div className="auth-status" role="status">{success}</div>
        <button className="auth-submit" type="button" onClick={onComplete}>Return to sign in<span>→</span></button>
      </> : <>
        <form onSubmit={submit} className="auth-form">
          {mode === "forgot" ? <>
            <label htmlFor="reset-email">Email</label>
            <input id="reset-email" type="email" autoComplete="email" required value={email} onChange={event => setEmail(event.target.value)} placeholder="you@example.com" />
          </> : <>
            <PasswordField id="reset-password" label="New password" value={password} onChange={setPassword} visible={showPassword} onToggle={() => setShowPassword(value => !value)} />
            <PasswordField id="reset-confirm-password" label="Confirm new password" value={confirmPassword} onChange={setConfirmPassword} visible={showConfirmPassword} onToggle={() => setShowConfirmPassword(value => !value)} placeholder="Re-enter your new password" />
          </>}
          {error && <div className="auth-error" role="alert">{error}</div>}
          {success && <div className="auth-status" role="status">{success}</div>}
          <button className="auth-submit" type="submit" disabled={busy}>
            {busy ? "Please wait…" : mode === "forgot" ? "Send reset link" : "Update password"}<span>→</span>
          </button>
        </form>
        <div className="auth-switch">
          {mode === "forgot" ? <>Remembered your password?<button type="button" onClick={onCancel}>Sign in</button></> : <>Need another link?<button type="button" onClick={() => { setMode("forgot"); setToken(""); setPassword(""); setConfirmPassword(""); setError(""); setSuccess(""); }}>Request a new reset</button></>}
        </div>
      </>}
      <p className="auth-footnote">Credentials are sent only to your configured Mark API.</p>
    </section>
  </main>;
}
