import { Link } from "react-router";
import type { DashboardSummary } from "../api/types";
import { Badge, Card, Empty, ErrorBox, Loading, Page, Stat, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { Bug, ChevronRight, Fingerprint, LayoutDashboard, MonitorSmartphone, RefreshCw, ScanSearch, ShieldAlert, ShieldCheck, ShieldOff, Siren, WifiOff } from "../components/icons";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function bySeverity(m: Record<string, number>) {
  const keys = [...SEVERITIES, ...Object.keys(m).filter((k) => !SEVERITIES.includes(k))];
  return keys.filter((k) => m[k]).map((k) => (
    <span key={k} className="sev-count">
      <Badge value={k} /> {m[k]}
    </span>
  ));
}

export function Overview() {
  const { data: s, error, loading, reload } = useApi<DashboardSummary>("/dashboard/summary");
  const d = s?.devices as Record<string, number> & { by_platform: Record<string, number> } | undefined;
  const p = s?.protection as Record<string, number> | undefined;
  const t = s?.threats as { active_by_severity: Record<string, number>; active_total: number; detected_last_7d: number } | undefined;
  const v = s?.vulnerabilities as
    | { affected_by_severity: Record<string, number>; affected_total: number; needs_review: number; kev_open: number; devices_affected: number }
    | undefined;
  const scans = (s?.scans as { last_7d_by_status: Record<string, number> } | undefined)?.last_7d_by_status ?? {};

  return (
    <Page
      title="Overview"
      icon={LayoutDashboard}
      actions={
        <button className="secondary" onClick={reload}>
          <RefreshCw size={15} aria-hidden />
          Refresh
        </button>
      }
    >
      <ErrorBox error={error} />
      <Loading when={loading && !s} />
      {s && d && p && t && v && (
        <>
          <p className="muted">
            Counts of what devices and feeds have reported, as of {fmtDate(s.generated_at)}. A device that has not
            reported for {s.stale_after_hours} h is counted as having no recent report rather than as protected.
          </p>
          <div className="stats">
            <Stat icon={MonitorSmartphone} label="Active devices" value={d.active} hint={Object.entries(d.by_platform).map(([k, n]) => `${k}: ${n}`).join(", ")} />
            <Stat icon={WifiOff} label={`No report in ${s.stale_after_hours} h`} value={d.stale} tone={d.stale ? "amber" : undefined} />
            <Stat icon={ShieldOff} label="Real-time protection off" value={p.realtime_off} tone={p.realtime_off ? "red" : undefined} />
            <Stat icon={Fingerprint} label="Integrity compromised" value={p.integrity_compromised} tone={p.integrity_compromised ? "red" : undefined} />
            <Stat icon={Bug} label="Active threats" value={t.active_total} tone={t.active_total ? "red" : undefined} />
            <Stat icon={Siren} label="KEV-listed open CVEs" value={v.kev_open} tone={v.kev_open ? "red" : undefined} />
          </div>
          <div className="grid2">
            <Card title="Protection (fresh reports)" icon={ShieldCheck}>
              <table className="kv">
                <tbody>
                  <tr><th>Devices reporting</th><td>{p.reporting}</td></tr>
                  <tr><th>Real-time on / off / not reported</th><td>{p.realtime_on} / {p.realtime_off} / {p.realtime_unknown}</td></tr>
                  <tr><th>Integrity warning / compromised</th><td>{p.integrity_warning} / {p.integrity_compromised}</td></tr>
                  <tr><th>Revoked devices</th><td>{d.revoked}</td></tr>
                </tbody>
              </table>
            </Card>
            <Card title="Threats and scans" icon={ScanSearch}>
              <table className="kv">
                <tbody>
                  <tr><th>Active by severity</th><td>{t.active_total ? bySeverity(t.active_by_severity) : "none"}</td></tr>
                  <tr><th>Detected in last 7 days</th><td>{t.detected_last_7d}</td></tr>
                  <tr><th>Scans in last 7 days</th><td>{Object.keys(scans).length ? Object.entries(scans).map(([k, n]) => <span key={k} className="sev-count"><Badge value={k} /> {n}</span>) : "none"}</td></tr>
                </tbody>
              </table>
            </Card>
          </div>
          <Card
            title="Highest-priority vulnerabilities"
            icon={ShieldAlert}
            actions={<Link to="/vulnerabilities">All vulnerabilities <ChevronRight size={14} aria-hidden /></Link>}
          >
            <p className="muted">
              {v.affected_total} affected findings on {v.devices_affected} devices
              {v.affected_total > 0 && <> ({bySeverity(v.affected_by_severity)})</>}; {v.needs_review} need review. Ordered
              by CISA KEV listing, then risk score.
            </p>
            {s.top_vulnerabilities.length === 0 ? (
              <Empty>No open vulnerability findings.</Empty>
            ) : (
              <table>
                <thead>
                  <tr><th>CVE</th><th>Device</th><th>Severity</th><th>KEV</th><th>Risk</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {s.top_vulnerabilities.map((x) => (
                    <tr key={x.assessment_id}>
                      <td><Link to={`/vulnerabilities?cve=${x.cve_id}`}>{x.cve_id}</Link></td>
                      <td><Link to={`/devices/${x.device_id}`}>{x.hostname}</Link></td>
                      <td><Badge value={x.severity ?? "unscored"} /></td>
                      <td>{x.in_cisa_kev ? <Badge value="KEV" tone="red" /> : ""}</td>
                      <td>{x.risk_score?.toFixed(0) ?? "—"}</td>
                      <td><Badge value={x.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </>
      )}
    </Page>
  );
}
