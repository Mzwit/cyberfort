import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { Licence, LicenceKey } from "../api/types";
import { Badge, Card, Empty, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { BadgeCheck, Plus } from "../components/icons";

function licenceState(l: Licence): string {
  if (l.status === "revoked") return "revoked";
  if (l.expires_at && new Date(l.expires_at) < new Date()) return "expired";
  return "active";
}

export function Licences() {
  const [filter, setFilter] = useState("");
  const path = filter.includes("@") ? `/licences?email=${encodeURIComponent(filter.trim())}` : "/licences";
  const { data, error, loading, reload } = useApi<Licence[]>(path);
  const [issued, setIssued] = useState<LicenceKey | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [form, setForm] = useState({ customer_email: "", seats: 1, valid_days: 365, never_expires: false, send_email: true });

  async function run(fn: () => Promise<unknown>) {
    try {
      await fn();
      setActionError(null);
      reload();
    } catch (err) {
      setActionError((err as Error).message);
    }
  }

  function create(e: FormEvent) {
    e.preventDefault();
    void run(async () => setIssued(await api<LicenceKey>("/licences", {
      method: "POST",
      body: {
        customer_email: form.customer_email || null, seats: form.seats,
        valid_days: form.never_expires ? null : form.valid_days, send_email: form.send_email && !!form.customer_email,
      },
    })));
  }

  const reissue = (l: Licence) => {
    if (!window.confirm("Issue a new key? The old key stops working for new activations.")) return;
    void run(async () => setIssued(await api<LicenceKey>(`/licences/${l.id}/reissue?send_email=${!!l.customer_email}`, { method: "POST" })));
  };
  const release = (l: Licence) => {
    if (!window.confirm("Free every seat of this licence? Its computers must enter the key again.")) return;
    void run(() => api(`/licences/${l.id}/release-devices`, { method: "POST" }));
  };
  const revoke = (l: Licence) => {
    if (!window.confirm("Revoke this licence? Its computers lose protection when their trial is over.")) return;
    void run(() => api(`/licences/${l.id}/revoke`, { method: "POST" }));
  };

  return (
    <Page title="Licences" icon={BadgeCheck}>
      <Card title="Create a licence key" icon={Plus}>
        <form className="form-row" onSubmit={create}>
          <input type="email" placeholder="Customer email (optional)" aria-label="Customer email" value={form.customer_email} onChange={(e) => setForm({ ...form, customer_email: e.target.value })} />
          <label className="inline">Seats <input type="number" min={1} max={1000} value={form.seats} onChange={(e) => setForm({ ...form, seats: Number(e.target.value) })} style={{ width: 80 }} /></label>
          <label className="inline">Valid (days) <input type="number" min={1} max={3650} disabled={form.never_expires} value={form.valid_days} onChange={(e) => setForm({ ...form, valid_days: Number(e.target.value) })} style={{ width: 90 }} /></label>
          <label className="inline"><input type="checkbox" checked={form.never_expires} onChange={(e) => setForm({ ...form, never_expires: e.target.checked })} /> Never expires</label>
          <label className="inline"><input type="checkbox" checked={form.send_email} onChange={(e) => setForm({ ...form, send_email: e.target.checked })} /> Email the key</label>
          <button type="submit">Create</button>
        </form>
        {issued && (
          <div className="secret" role="status">
            <p><b>Copy this key now.</b> It is shown only once.{issued.emailed ? ` It was also emailed to ${issued.licence.customer_email}.` : ""}</p>
            <code data-testid="licence-key">{issued.licence_key}</code>
            <button className="small secondary" onClick={() => void navigator.clipboard?.writeText(issued.licence_key)}>Copy</button>
          </div>
        )}
      </Card>
      <div className="form-row">
        <input type="search" placeholder="Find by customer email" aria-label="Find by customer email" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <ErrorBox error={error ?? actionError} />
      <Loading when={loading} />
      {data && data.length === 0 && <Empty>No licences yet. Paid orders appear here automatically.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead><tr><th>Key</th><th>Customer</th><th>Seats used</th><th>Expires</th><th>Source</th><th>State</th><th>Created</th><th /></tr></thead>
          <tbody>
            {data.map((l) => (
              <tr key={l.id}>
                <td><code>…{l.key_hint}</code></td>
                <td>{l.customer_email ?? "—"}{l.customer_email && !l.emailed_at && <> <Badge value="not emailed" tone="amber" /></>}</td>
                <td>{l.devices_in_use} / {l.seats}</td>
                <td>{l.expires_at ? fmtDate(l.expires_at) : "Never"}</td>
                <td>{l.provider}</td>
                <td><Badge value={licenceState(l)} tone={licenceState(l) === "active" ? "green" : "grey"} /></td>
                <td>{fmtDate(l.created_at)}</td>
                <td className="actions">
                  {l.status === "active" && <>
                    <button className="small secondary" onClick={() => reissue(l)}>New key</button>{" "}
                    <button className="small secondary" onClick={() => release(l)}>Free seats</button>{" "}
                    <button className="small danger" onClick={() => revoke(l)}>Revoke</button>
                  </>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
