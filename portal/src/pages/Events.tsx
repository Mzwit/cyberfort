import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api, qs } from "../api/client";
import type { EventPage, SecurityEvent } from "../api/types";
import { Badge, Empty, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { Activity } from "../components/icons";

export function Events() {
  const [items, setItems] = useState<SecurityEvent[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  async function load(from: string | null) {
    setLoading(true);
    try {
      const p = await api<EventPage>(`/events${qs({ cursor: from, limit: 100 })}`);
      setItems((prev) => (from ? [...prev, ...p.items] : p.items));
      setCursor(p.next_cursor ?? null);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    void load(null);
  }, []);

  return (
    <Page title="Security events" icon={Activity}>
      <ErrorBox error={error} />
      {!loading && items.length === 0 && !error && <Empty>No events reported.</Empty>}
      {items.length > 0 && (
        <table>
          <thead><tr><th>Occurred</th><th>Device</th><th>Type</th><th>Severity</th><th>Source</th><th>Summary</th></tr></thead>
          <tbody>
            {items.map((e) => (
              <tr key={e.id}>
                <td>{fmtDate(e.occurred_at)}</td>
                <td><Link to={`/devices/${e.device_id}`}>device</Link></td>
                <td>{e.event_type}</td>
                <td><Badge value={e.severity} /></td>
                <td>{e.source}</td>
                <td>{e.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Loading when={loading} />
      {cursor && !loading && <button className="secondary" onClick={() => void load(cursor)}>Load older</button>}
    </Page>
  );
}
