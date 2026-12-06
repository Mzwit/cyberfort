import { useState } from "react";
import { useParams } from "react-router";
import { api, qs } from "../api/client";
import type { Device, Group, Policy, ScanSession, Software, Threat, Vulnerability } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { ThreatTable } from "../components/ThreatTable";
import { Badge, Card, Empty, ErrorBox, Flag, Loading, Page, ago, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { VulnTable } from "../components/VulnTable";
import { Cpu, MonitorSmartphone, ShieldCheck } from "../components/icons";

const FLAGS: [string, string][] = [
  ["realtime_protection", "Real-time protection"],
  ["ransomware_protection", "Ransomware protection"],
  ["behaviour_monitoring", "Behaviour monitoring"],
  ["web_protection", "Web protection"],
  ["network_protection", "Network protection"],
  ["firewall_enabled", "Firewall"],
  ["usb_protection", "USB protection"],
  ["os_defender_active", "OS protection (Defender / Play Protect)"],
];
const VALUES: [string, string][] = [
  ["device_integrity", "Device integrity"],
  ["engine_version", "Engine"],
  ["signature_version", "Signatures"],
  ["ml_model_version", "ML model"],
  ["security_patch", "Android security patch"],
  ["manufacturer", "Manufacturer"],
  ["model", "Model"],
  ["last_quick_scan_at", "Last quick scan"],
  ["last_full_scan_at", "Last full scan"],
  ["last_intel_sync_at", "Last intel sync"],
];

export function DeviceDetail() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const [tab, setTab] = useState<"threats" | "vulns" | "software" | "scans">("threats");
  const [actionError, setActionError] = useState<string | null>(null);
  const dev = useApi<Device>(`/devices/${id}`);
  const threats = useApi<Threat[]>(tab === "threats" ? `/threats${qs({ device_id: id, limit: 500 })}` : null);
  const vulns = useApi<Vulnerability[]>(tab === "vulns" ? `/vulnerabilities${qs({ device_id: id, status: "open", limit: 1000 })}` : null);
  const software = useApi<Software[]>(tab === "software" ? `/devices/${id}/software` : null);
  const scans = useApi<ScanSession[]>(tab === "scans" ? `/devices/${id}/scans` : null);
  const groups = useApi<Group[]>(can("devices:manage") ? "/groups" : null);
  const policies = useApi<Policy[]>(can("devices:manage") ? "/policies" : null);

  const d = dev.data;
  const st = (d?.security_state ?? {}) as Record<string, unknown>;

  async function patch(body: { group_id?: string | null; policy_id?: string | null }) {
    try {
      await api(`/devices/${id}`, { method: "PATCH", body });
      setActionError(null);
      dev.reload();
    } catch (e) {
      setActionError((e as Error).message);
    }
  }

  async function revoke() {
    if (!d || !window.confirm(`Revoke ${d.hostname}? Its credentials stop working immediately and it must be re-enrolled.`)) return;
    try {
      await api(`/devices/${id}/revoke`, { method: "POST" });
      dev.reload();
    } catch (e) {
      setActionError((e as Error).message);
    }
  }

  return (
    <Page
      title={d?.hostname ?? "Device"}
      icon={MonitorSmartphone}
      actions={d && can("devices:manage") && d.status === "active" && <button className="danger" onClick={() => void revoke()}>Revoke device</button>}
    >
      <ErrorBox error={dev.error ?? actionError} />
      <Loading when={dev.loading && !d} />
      {d && (
        <>
          <div className="grid2">
            <Card title="Device" icon={Cpu}>
              <table className="kv">
                <tbody>
                  <tr><th>Status</th><td><Badge value={d.status} tone={d.status === "active" ? "green" : "grey"} /></td></tr>
                  <tr><th>Platform</th><td>{d.platform} ({d.architecture ?? "unknown arch"})</td></tr>
                  <tr><th>OS</th><td>{d.os_name} {d.os_version} {d.os_build && `(${d.os_build})`}</td></tr>
                  <tr><th>Agent</th><td>{d.agent_version}</td></tr>
                  <tr><th>Enrolled</th><td>{fmtDate(d.enrolled_at)}</td></tr>
                  <tr><th>Last seen</th><td>{fmtDate(d.last_seen_at)} ({ago(d.last_seen_at)})</td></tr>
                  {d.revoked_at && <tr><th>Revoked</th><td>{fmtDate(d.revoked_at)}</td></tr>}
                  <tr>
                    <th>Group</th>
                    <td>
                      {can("devices:manage") && groups.data ? (
                        <select aria-label="Group" value={d.group_id ?? ""} onChange={(e) => void patch({ group_id: e.target.value || null })}>
                          <option value="">None</option>
                          {groups.data.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                        </select>
                      ) : (d.group_id ?? "none")}
                    </td>
                  </tr>
                  <tr>
                    <th>Policy</th>
                    <td>
                      {can("devices:manage") && policies.data ? (
                        <select aria-label="Policy" value={d.policy_id ?? ""} onChange={(e) => void patch({ policy_id: e.target.value || null })}>
                          <option value="">Group / default</option>
                          {policies.data.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                        </select>
                      ) : (d.policy_id ?? "group / default")}
                    </td>
                  </tr>
                </tbody>
              </table>
            </Card>
            <Card title="Last reported protection state" icon={ShieldCheck}>
              {d.security_state ? (
                <table className="kv">
                  <tbody>
                    {FLAGS.map(([k, label]) => <tr key={k}><th>{label}</th><td><Flag value={st[k]} /></td></tr>)}
                    {VALUES.filter(([k]) => st[k] !== undefined && st[k] !== null).map(([k, label]) => (
                      <tr key={k}><th>{label}</th><td>{k.endsWith("_at") ? fmtDate(String(st[k])) : k === "device_integrity" ? <Badge value={String(st[k])} /> : String(st[k])}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <Empty>The agent has not reported its protection state yet.</Empty>
              )}
            </Card>
          </div>
          <div className="tabs" role="tablist">
            {(["threats", "vulns", "software", "scans"] as const).map((t) => (
              <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "tab active" : "tab"} onClick={() => setTab(t)}>
                {{ threats: "Threats", vulns: "Open vulnerabilities", software: "Software", scans: "Scans" }[t]}
              </button>
            ))}
          </div>
          <Card>
            {tab === "threats" && (<><ErrorBox error={threats.error} />{threats.data && <ThreatTable threats={threats.data} onChange={threats.reload} showDevice={false} />}</>)}
            {tab === "vulns" && (<><ErrorBox error={vulns.error} />{vulns.data && <VulnTable rows={vulns.data} onChange={vulns.reload} showDevice={false} />}</>)}
            {tab === "software" && (
              <>
                <ErrorBox error={software.error} />
                {software.data && (software.data.length === 0 ? <Empty>No inventory reported.</Empty> : (
                  <table>
                    <thead><tr><th>Name</th><th>Vendor</th><th>Version</th><th>Source</th><th>Last seen</th></tr></thead>
                    <tbody>{software.data.map((s) => <tr key={s.id}><td>{s.name}</td><td>{s.vendor ?? "—"}</td><td>{s.version ?? "—"}</td><td>{s.install_source ?? "—"}</td><td>{ago(s.last_seen_at)}</td></tr>)}</tbody>
                  </table>
                ))}
              </>
            )}
            {tab === "scans" && (
              <>
                <ErrorBox error={scans.error} />
                {scans.data && (scans.data.length === 0 ? <Empty>No scans reported.</Empty> : (
                  <table>
                    <thead><tr><th>Started</th><th>Type</th><th>Status</th><th>Objects</th><th>Threats</th><th>Engine / signatures</th></tr></thead>
                    <tbody>{scans.data.map((s) => (
                      <tr key={s.id}><td>{fmtDate(s.started_at)}</td><td>{s.scan_type}</td><td><Badge value={s.status} />{s.error && <span className="muted"> {s.error}</span>}</td><td>{s.objects_scanned}</td><td>{s.threats_found}</td><td>{s.engine_version ?? "—"} / {s.signature_version ?? "—"}</td></tr>
                    ))}</tbody>
                  </table>
                ))}
              </>
            )}
          </Card>
        </>
      )}
    </Page>
  );
}
