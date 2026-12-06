import { useState } from "react";
import { useSearchParams } from "react-router";
import { qs } from "../api/client";
import type { Vulnerability } from "../api/types";
import { ErrorBox, Loading, Page } from "../components/ui";
import { useApi } from "../components/useApi";
import { VulnTable } from "../components/VulnTable";
import { ShieldAlert } from "../components/icons";

export function Vulnerabilities() {
  const [params] = useSearchParams();
  const [status, setStatus] = useState("open");
  const [kevOnly, setKevOnly] = useState(false);
  const [minRisk, setMinRisk] = useState(0);
  const [cve, setCve] = useState(params.get("cve") ?? "");
  const { data, error, loading, reload } = useApi<Vulnerability[]>(
    `/vulnerabilities${qs({ status, kev_only: kevOnly || undefined, min_risk: minRisk || undefined, limit: 1000 })}`,
  );
  const rows = (data ?? []).filter((v) => !cve || v.cve_id.toUpperCase().includes(cve.trim().toUpperCase()));
  return (
    <Page title="Vulnerabilities" icon={ShieldAlert}>
      <div className="filters">
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="open">Open (affected + needs review)</option>
          <option value="affected">Affected</option>
          <option value="needs_review">Needs review</option>
          <option value="mitigated">Mitigated</option>
          <option value="patched">Patched</option>
        </select>
        <label className="inline"><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> CISA KEV only</label>
        <label className="inline">Min risk <input type="number" min={0} max={100} value={minRisk} onChange={(e) => setMinRisk(Number(e.target.value))} style={{ width: 70 }} /></label>
        <input placeholder="Filter CVE id" value={cve} onChange={(e) => setCve(e.target.value)} />
      </div>
      <p className="muted">
        "Affected" means the installed version is inside a published vulnerable range. "Needs review" means the product name
        matched but the version could not be compared, so nobody should assume it is vulnerable or safe.
      </p>
      <ErrorBox error={error} />
      <Loading when={loading} />
      {data && <VulnTable rows={rows} onChange={reload} />}
    </Page>
  );
}
