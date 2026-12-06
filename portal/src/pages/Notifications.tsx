import { api } from "../api/client";
import type { Notification } from "../api/types";
import { Badge, Empty, ErrorBox, Loading, Page, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { Bell } from "../components/icons";

export function Notifications() {
  const { data, error, loading, reload } = useApi<Notification[]>("/notifications");
  return (
    <Page title="Notifications" icon={Bell}>
      <ErrorBox error={error} />
      <Loading when={loading} />
      {data && data.length === 0 && <Empty>No notifications.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead><tr><th>Created</th><th>Severity</th><th>Title</th><th>Details</th><th /></tr></thead>
          <tbody>
            {data.map((n) => (
              <tr key={n.id} className={n.read_at ? "muted-row" : ""}>
                <td>{fmtDate(n.created_at)}</td>
                <td><Badge value={n.severity} /></td>
                <td>{n.title}</td>
                <td>{n.body}</td>
                <td>{!n.read_at && <button className="small secondary" onClick={() => void api(`/notifications/${n.id}/read`, { method: "POST" }).then(reload)}>Mark read</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Page>
  );
}
