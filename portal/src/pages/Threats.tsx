import { useState } from "react";
import { qs } from "../api/client";
import type { Threat } from "../api/types";
import { ThreatTable } from "../components/ThreatTable";
import { ErrorBox, Loading, Page } from "../components/ui";
import { useApi } from "../components/useApi";
import { Bug } from "../components/icons";

export function Threats() {
  const [status, setStatus] = useState("active");
  const { data, error, loading, reload } = useApi<Threat[]>(`/threats${qs({ status, limit: 500 })}`);
  return (
    <Page
      title="Threats"
      icon={Bug}
      actions={
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="active">Active</option>
          <option value="quarantined">Quarantined</option>
          <option value="removed">Removed</option>
          <option value="allowed">Allowed</option>
          <option value="restored">Restored</option>
          <option value="">All</option>
        </select>
      }
    >
      <p className="muted">Detections reported by agents. ML and heuristic detections are shown as reported, with their confidence and explanation.</p>
      <ErrorBox error={error} />
      <Loading when={loading} />
      {data && <ThreatTable threats={data} onChange={reload} />}
    </Page>
  );
}
