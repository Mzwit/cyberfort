import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { EnrollmentToken, EnrollmentTokenCreated, Group } from "../api/types";
import { Badge, Card, Empty, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { KeyRound, Plus } from "../components/icons";

export function Enrollment() {
  const { data, error, loading, reload } = useApi<EnrollmentToken[]>("/enrollment-tokens");
  const groups = useApi<Group[]>("/groups");
  const [created, setCreated] = useState<EnrollmentTokenCreated | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [form, setForm] = useState({ label: "", max_uses: 10, expires_in_hours: 72, group_id: "" });

  async function create(e: FormEvent) {
    e.preventDefault();
    try {
      setCreated(await api<EnrollmentTokenCreated>("/enrollment-tokens", { method: "POST", body: { ...form, label: form.label || null, group_id: form.group_id || null } }));
      setActionError(null);
      reload();
    } catch (err) {
      setActionError((err as Error).message);
    }
  }

  async function revoke(t: EnrollmentToken) {
    if (!window.confirm(`Revoke token "${t.label ?? t.id}"? Devices already enrolled are not affected.`)) return;
    try {
      await api(`/enrollment-tokens/${t.id}`, { method: "DELETE" });
      reload();
    } catch (err) {
      setActionError((err as Error).message);
    }
  }

  const state = (t: EnrollmentToken) =>
    t.revoked_at ? "revoked" : new Date(t.expires_at) < new Date() ? "expired" : t.use_count >= t.max_uses ? "used up" : "usable";

  return (
    <Page title="Device enrolment" icon={KeyRound}>
      <Card title="Create enrolment token" icon={Plus}>
        <form className="form-row" onSubmit={create}>
          <input placeholder="Label, e.g. Finance laptops" aria-label="Token label" value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} />
          <label className="inline">Max uses <input type="number" min={1} max={10000} value={form.max_uses} onChange={(e) => setForm({ ...form, max_uses: Number(e.target.value) })} style={{ width: 90 }} /></label>
          <label className="inline">Valid for (hours) <input type="number" min={1} max={720} value={form.expires_in_hours} onChange={(e) => setForm({ ...form, expires_in_hours: Number(e.target.value) })} style={{ width: 90 }} /></label>
          <select aria-label="Group" value={form.group_id} onChange={(e) => setForm({ ...form, group_id: e.target.value })}>
            <option value="">No group</option>
            {groups.data?.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
          <button type="submit">Create</button>
        </form>
        {created && (
          <div className="secret" role="status">
            <p><b>Copy this token now.</b> It is shown only once; the server keeps only its hash.</p>
            <code data-testid="enrollment-token">{created.token}</code>
            <button className="small secondary" onClick={() => void navigator.clipboard?.writeText(created.token)}>Copy</button>
          </div>
        )}
      </Card>
      <ErrorBox error={error ?? actionError} />
      <Loading when={loading} />
      {data && data.length === 0 && <Empty>No enrolment tokens.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead><tr><th>Label</th><th>Uses</th><th>Expires</th><th>State</th><th>Created</th><th /></tr></thead>
          <tbody>
            {data.map((t) => (
              <tr key={t.id}>
                <td>{t.label ?? "—"}</td>
                <td>{t.use_count} / {t.max_uses}</td>
                <td>{fmtDate(t.expires_at)}</td>
                <td><Badge value={state(t)} tone={state(t) === "usable" ? "green" : "grey"} /></td>
                <td>{fmtDate(t.created_at)}</td>
                <td>{!t.revoked_at && <button className="small danger" onClick={() => void revoke(t)}>Revoke</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
