import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { Role, User } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { assignableRoles } from "../auth/rbac";
import { Badge, Card, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { Plus, Users as UsersIcon } from "../components/icons";

export function Users() {
  const { user: me, can } = useAuth();
  const { data, error, loading, reload } = useApi<User[]>("/users");
  const [actionError, setActionError] = useState<string | null>(null);
  const [form, setForm] = useState({ email: "", full_name: "", password: "", role: "viewer" as Role });
  const roles = assignableRoles(me?.role ?? "viewer");
  const manage = can("users:manage");

  async function run(fn: () => Promise<unknown>) {
    try {
      await fn();
      setActionError(null);
      reload();
    } catch (e) {
      setActionError((e as Error).message);
    }
  }

  async function create(e: FormEvent) {
    e.preventDefault();
    await run(async () => {
      await api("/users", { method: "POST", body: { ...form, full_name: form.full_name || null } });
      setForm({ email: "", full_name: "", password: "", role: "viewer" });
    });
  }

  return (
    <Page title="Users" icon={UsersIcon}>
      <ErrorBox error={error ?? actionError} />
      <Loading when={loading} />
      {data && (
        <table>
          <thead><tr><th>Email</th><th>Name</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Created</th></tr></thead>
          <tbody>
            {data.map((u) => {
              const editable = manage && u.id !== me?.id && roles.includes(u.role);
              return (
                <tr key={u.id}>
                  <td>{u.email}</td>
                  <td>{u.full_name ?? "—"}</td>
                  <td>
                    {editable ? (
                      <select aria-label={`Role of ${u.email}`} value={u.role} onChange={(e) => void run(() => api(`/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } }))}>
                        {roles.map((r) => <option key={r} value={r}>{r}</option>)}
                      </select>
                    ) : u.role}
                  </td>
                  <td>
                    <Badge value={u.is_active ? "active" : "disabled"} tone={u.is_active ? "green" : "grey"} />{" "}
                    {editable && (
                      <button className="small secondary" onClick={() => void run(() => api(`/users/${u.id}`, { method: "PATCH", body: { is_active: !u.is_active } }))}>
                        {u.is_active ? "Disable" : "Enable"}
                      </button>
                    )}
                  </td>
                  <td>{fmtDate(u.last_login_at)}</td>
                  <td>{fmtDate(u.created_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {manage && (
        <Card title="Add user" icon={Plus}>
          <form className="form-row" onSubmit={create}>
            <input type="email" placeholder="Email" aria-label="New user email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            <input placeholder="Full name (optional)" aria-label="New user name" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />
            <input type="password" placeholder="Initial password (min 12 chars)" aria-label="New user password" autoComplete="new-password" required value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
            <select aria-label="New user role" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
              {roles.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
            <button type="submit">Add user</button>
          </form>
        </Card>
      )}
    </Page>
  );
}
