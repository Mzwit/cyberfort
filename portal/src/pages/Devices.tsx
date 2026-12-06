import { useState } from "react";
import { Link } from "react-router";
import { qs } from "../api/client";
import type { Device } from "../api/types";
import { Badge, Empty, ErrorBox, Flag, Loading, Page, ago } from "../components/ui";
import { useApi } from "../components/useApi";
import { MonitorSmartphone } from "../components/icons";

export function Devices() {
  const [status, setStatus] = useState("active");
  const { data, error, loading } = useApi<Device[]>(`/devices${qs({ status, limit: 500 })}`);
  return (
    <Page
      title="Devices"
      icon={MonitorSmartphone}
      actions={
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="active">Active</option>
          <option value="revoked">Revoked</option>
          <option value="">All</option>
        </select>
      }
    >
      <ErrorBox error={error} />
      <Loading when={loading} />
      {data && data.length === 0 && <Empty>No devices. Create an enrolment token and install an agent to add one.</Empty>}
      {data && data.length > 0 && (
        <table>
          <thead>
            <tr><th>Host</th><th>Platform</th><th>OS</th><th>Agent</th><th>Real-time</th><th>Integrity</th><th>Last seen</th><th>Status</th></tr>
          </thead>
          <tbody>
            {data.map((d) => {
              const st = (d.security_state ?? {}) as Record<string, unknown>;
              return (
                <tr key={d.id}>
                  <td><Link to={`/devices/${d.id}`}>{d.hostname}</Link></td>
                  <td>{d.platform}</td>
                  <td>{d.os_name} {d.os_version}</td>
                  <td>{d.agent_version}</td>
                  <td><Flag value={st.realtime_protection} /></td>
                  <td>{st.device_integrity ? <Badge value={String(st.device_integrity)} /> : <span className="muted">not reported</span>}</td>
                  <td title={d.last_seen_at ?? ""}>{ago(d.last_seen_at)}</td>
                  <td><Badge value={d.status} tone={d.status === "active" ? "green" : "grey"} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Page>
  );
}
