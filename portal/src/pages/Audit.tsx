import { useEffect, useState } from "react";
import { api, qs } from "../api/client";
import type { Audit as AuditRow, AuditVerify } from "../api/types";
import { Badge, Card, Empty, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { ScrollText } from "../components/icons";

export function Audit() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [action, setAction] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [more, setMore] = useState(false);
  const [verify, setVerify] = useState<AuditVerify | null>(null);

  async function load(before: number | null, reset: boolean) {
    setLoading(true);
    try {
      const page = await api<AuditRow[]>(`/audit-logs${qs({ action: action || null, before_id: before, limit: 100 })}`);
      setRows((prev) => (reset ? page : [...prev, ...page]));
      setMore(page.length === 100);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    void load(null, true);
  }, [action]);

  return (
    <Page
      title="Audit log"
      icon={ScrollText}
      actions={
        <button className="secondary" onClick={() => void api<AuditVerify>("/audit-logs/verify").then(setVerify, (e: Error) => setError(e.message))}>
          Verify hash chain
        </button>
      }
    >
      {verify && (
        <Card>
          {verify.valid ? (
            <div><Badge value="intact" tone="green" /> Checked {verify.checked} entries: every entry links to the previous one.</div>
          ) : (
            <div role="alert"><Badge value="broken" tone="red" /> Chain broken at entry {verify.first_bad_id}: {verify.reason}</div>
          )}
        </Card>
      )}
      <div className="filters">
        <input placeholder="Filter by action, e.g. device.revoked" value={action} onChange={(e) => setAction(e.target.value)} />
      </div>
      <ErrorBox error={error} />
      {!loading && rows.length === 0 && !error && <Empty>No entries.</Empty>}
      {rows.length > 0 && (
        <table>
          <thead><tr><th>#</th><th>Time</th><th>Action</th><th>Actor</th><th>Target</th><th>Outcome</th><th>IP</th><th>Details</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{r.id}</td>
                <td>{fmtDate(r.created_at)}</td>
                <td><code>{r.action}</code></td>
                <td>{r.actor_type}{r.actor_id && <span className="muted"> {r.actor_id.slice(0, 8)}</span>}</td>
                <td>{r.target_type ?? "—"}{r.target_id && <span className="muted"> {r.target_id.slice(0, 8)}</span>}</td>
                <td><Badge value={r.outcome} tone={r.outcome === "success" ? "green" : "red"} /></td>
                <td>{r.ip ?? "—"}</td>
                <td>{r.details ? <code>{JSON.stringify(r.details)}</code> : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Loading when={loading} />
      {more && !loading && <button className="secondary" onClick={() => void load(rows[rows.length - 1].id, false)}>Load older</button>}
    </Page>
  );
}
