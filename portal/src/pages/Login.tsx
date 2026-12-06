import { useState, type FormEvent } from "react";
import { Navigate } from "react-router";
import { useAuth } from "../auth/AuthContext";
import { Brand } from "../components/Layout";
import { Fingerprint, Lock, Mail, Radar, ScanSearch, ShieldCheck } from "../components/icons";

export function Login() {
  const { user, login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email, password);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login">
      <aside className="login-hero">
        <div>
          <Brand subtitle="Endpoint security for Windows and Android" />
          <h1>One console for your devices, threats and vulnerabilities.</h1>
          <ul>
            <li><ScanSearch size={20} aria-hidden /> Signed detection content: hash signatures, YARA rules, PE heuristics</li>
            <li><Radar size={20} aria-hidden /> CVEs matched to the exact OS build and installed software</li>
            <li><Fingerprint size={20} aria-hidden /> Optional hardware-key device binding; every admin action audited</li>
          </ul>
        </div>
        <p className="muted">Counts shown in the console are what devices and feeds actually reported.</p>
      </aside>
      <div className="login-pane">
        <form className="card login-card" onSubmit={submit}>
          <h2>
            <ShieldCheck size={20} aria-hidden />
            Sign in
          </h2>
          <p className="muted">Use your organisation account.</p>
          <label>
            Email
            <span className="input-icon">
              <Mail size={16} aria-hidden />
              <input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </span>
          </label>
          <label>
            Password
            <span className="input-icon">
              <Lock size={16} aria-hidden />
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </span>
          </label>
          {error && (
            <div className="error" role="alert">
              {error}
            </div>
          )}
          <button type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
