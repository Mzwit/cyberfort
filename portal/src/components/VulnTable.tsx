import { Fragment, useState } from "react";
import { Link } from "react-router";
import { api } from "../api/client";
import type { Vulnerability } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { Badge, Empty, ErrorBox } from "./ui";

export function VulnTable({ rows, onChange, showDevice = true }: { rows: Vulnerability[]; onChange: () => void; showDevice?: boolean }) {
  const { can } = useAuth();
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function update(v: Vulnerability, status: "mitigated" | "needs_review") {
    const note = window.prompt(
      status === "mitigated"
        ? `Describe the mitigation for ${v.cve_id} on ${v.hostname} (required, audited):`
        : `Why should ${v.cve_id} be reviewed again? (required, audited)`,
      "",
    );
    if (!note) return;
    try {
      await api(`/vulnerabilities/${v.id}`, { method: "PATCH", body: { status, note } });
      setError(null);
      onChange();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  if (rows.length === 0) return <Empty>No findings match.</Empty>;
  return (
    <>
      <ErrorBox error={error} />
      <table>
        <thead>
          <tr>
            <th>CVE</th>{showDevice && <th>Device</th>}<th>Severity</th><th>CVSS</th><th>EPSS pct</th><th>KEV</th><th>Risk</th><th>Status</th>
            {can("threats:manage") && <th />}
          </tr>
        </thead>
        <tbody>
          {rows.map((v) => (
            <Fragment key={v.id}>
              <tr className="clickable" onClick={() => setOpen(open === v.id ? null : v.id)}>
                <td><a href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`} target="_blank" rel="noreferrer noopener" onClick={(e) => e.stopPropagation()}>{v.cve_id}</a></td>
                {showDevice && <td><Link to={`/devices/${v.device_id}`} onClick={(e) => e.stopPropagation()}>{v.hostname}</Link></td>}
                <td><Badge value={v.severity ?? "unscored"} /></td>
                <td>{v.cvss_score ?? "—"}</td>
                <td>{v.epss_percentile !== null && v.epss_percentile !== undefined ? `${(v.epss_percentile * 100).toFixed(0)}%` : "—"}</td>
                <td>{v.in_cisa_kev ? <Badge value="KEV" tone="red" /> : ""}</td>
                <td>{v.risk_score?.toFixed(0) ?? "—"}</td>
                <td><Badge value={v.status} /></td>
                {can("threats:manage") && (
                  <td className="actions" onClick={(e) => e.stopPropagation()}>
                    {(v.status === "affected" || v.status === "needs_review") && (
                      <button className="small" onClick={() => void update(v, "mitigated")}>Mark mitigated</button>
                    )}
                    {v.status === "mitigated" && (
                      <button className="small secondary" onClick={() => void update(v, "needs_review")}>Reopen</button>
                    )}
                  </td>
                )}
              </tr>
              {open === v.id && (
                <tr className="detail">
                  <td colSpan={9}>
                    <div>{v.summary}</div>
                    <div><b>Why it matched:</b> <code>{JSON.stringify(v.match_evidence)}</code></div>
                    {v.risk_factors && <div><b>Risk factors:</b> <code>{JSON.stringify(v.risk_factors)}</code></div>}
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
