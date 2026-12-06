import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Card, ErrorBox, Page } from "../components/ui";
import { useApi } from "../components/useApi";
import type { Organisation } from "../api/types";
import { Lock, UserRound } from "../components/icons";

export function Account() {
  const { user, logout } = useAuth();
  const org = useApi<Organisation>("/organisation");
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api("/auth/change-password", { method: "POST", body: { current_password: cur, new_password: next } });
      setDone(true);
      setError(null);
      // The backend revokes all sessions on password change.
      setTimeout(() => void logout(), 1500);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Page title="Account" icon={UserRound}>
      <Card title="Profile" icon={UserRound}>
        <table className="kv"><tbody>
          <tr><th>Email</th><td>{user?.email}</td></tr>
          <tr><th>Role</th><td>{user?.role}</td></tr>
          <tr><th>Organisation</th><td>{org.data?.name ?? "—"}</td></tr>
        </tbody></table>
      </Card>
      <Card title="Change password" icon={Lock}>
        <form className="form-row" onSubmit={submit}>
          <input type="password" placeholder="Current password" aria-label="Current password" autoComplete="current-password" required value={cur} onChange={(e) => setCur(e.target.value)} />
          <input type="password" placeholder="New password (min 12 chars)" aria-label="New password" autoComplete="new-password" required value={next} onChange={(e) => setNext(e.target.value)} />
          <button type="submit">Change password</button>
        </form>
        <ErrorBox error={error} />
        {done && <p role="status">Password changed. Signing you out of every session…</p>}
      </Card>
    </Page>
  );
}
