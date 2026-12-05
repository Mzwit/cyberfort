import { Fragment, useState } from "react";
import { Link } from "react-router";
import { api } from "../api/client";
import type { Threat } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { Badge, Empty, ErrorBox, fmtDate } from "./ui";

export function ThreatTable({ threats, onChange, showDevice = true }: { threats: Threat[]; onChange: () => void; showDevice?: boolean }) {
  const { can } = useAuth();
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function setStatus(t: Threat, status: "allowed" | "removed" | "active") {
    const note = window.prompt(`Note for marking ${t.threat_name} as ${status} (recorded in the audit log):`, "");
    if (note === null) return;
    try {
      await api(`/threats/${t.id}`, { method: "PATCH", body: { status, note: note || null } });
      setError(null);
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (threats.length === 0) return <Empty>No threats.</Empty>;
  return (
    <>
      <ErrorBox error={error} />
      <table>
        <thead>
          <tr>
            <th>Detected</th><th>Threat</th>{showDevice && <th>Device</th>}<th>Severity</th><th>Method</th><th>Confidence</th><th>Status</th>
            {can("threats:manage") && <th />}
          </tr>
        </thead>
        <tbody>
          {threats.map((t) => (
            <Fragment key={t.id}>
              <tr className="clickable" onClick={() => setOpen(open === t.id ? null : t.id)}>
                <td>{fmtDate(t.detected_at)}</td>
                <td>{t.threat_name}</td>
                {showDevice && <td><Link to={`/devices/${t.device_id}`} onClick={(e) => e.stopPropagation()}>device</Link></td>}
                <td><Badge value={t.severity} /></td>
                <td>{t.detection_method}</td>
                <td>{(t.confidence * 100).toFixed(0)}%</td>
                <td><Badge value={t.status} /></td>
                {can("threats:manage") && (
                  <td className="actions" onClick={(e) => e.stopPropagation()}>
                    {t.status === "active" ? (
                      <>
                        <button className="small" onClick={() => void setStatus(t, "removed")}>Mark removed</button>
                        <button className="small secondary" onClick={() => void setStatus(t, "allowed")}>Allow</button>
                      </>
                    ) : (
                      (t.status === "allowed" || t.status === "removed") && (
                        <button className="small secondary" onClick={() => void setStatus(t, "active")}>Reopen</button>
                      )
                    )}
                  </td>
                )}
              </tr>
              {open === t.id && (
                <tr className="detail">
                  <td colSpan={8}>
                    <div><b>Path:</b> <code>{t.object_path ?? "—"}</code></div>
                    <div><b>Explanation:</b> {t.explanation ?? "—"}</div>
                    {t.family && <div><b>Family:</b> {t.family}</div>}
                    {t.resolved_at && <div><b>Resolved:</b> {fmtDate(t.resolved_at)}</div>}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </>
  );
}
