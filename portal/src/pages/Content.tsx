import type { AiModel, ContentPackage, IntelSource } from "../api/types";
import { Badge, Card, Empty, ErrorBox, Page, ago, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { BadgeCheck, Cpu, Package, Radar } from "../components/icons";

function metric(m: Record<string, unknown> | null, path: string[]): string {
  let v: unknown = m;
  for (const k of path) v = (v as Record<string, unknown> | undefined)?.[k];
  return typeof v === "number" ? v.toFixed(4) : "—";
}

export function Content() {
  const sources = useApi<IntelSource[]>("/intel/sources");
  const packages = useApi<ContentPackage[]>("/content-packages");
  const models = useApi<AiModel[]>("/ai-models");
  return (
    <Page title="Content and intelligence" icon={Package}>
      <Card title="Vulnerability feeds" icon={Radar}>
        <ErrorBox error={sources.error} />
        {sources.data?.length === 0 && <Empty>No feed has run yet. Start the intel scheduler on the backend.</Empty>}
        {sources.data && sources.data.length > 0 && (
          <table>
            <thead><tr><th>Feed</th><th>Kind</th><th>Last success</th><th>Last attempt</th><th>Last error</th></tr></thead>
            <tbody>
              {sources.data.map((s) => (
                <tr key={s.id}>
                  <td>{s.name}</td>
                  <td>{s.kind}</td>
                  <td>{s.last_success_at ? ago(s.last_success_at) : <Badge value="never" tone="amber" />}</td>
                  <td>{fmtDate(s.last_sync_started_at)}</td>
                  <td>{s.last_error ? <span className="error-text">{s.last_error}</span> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Signed content packages" icon={BadgeCheck}>
        <ErrorBox error={packages.error} />
        {packages.data?.length === 0 && <Empty>No packages published.</Empty>}
        {packages.data && packages.data.length > 0 && (
          <table>
            <thead><tr><th>Component</th><th>Channel</th><th>Platform</th><th>Version</th><th>Status</th><th>Rollout</th><th>Key</th><th>SHA-256</th><th>Published</th></tr></thead>
            <tbody>
              {packages.data.map((p) => (
                <tr key={p.id}>
                  <td>{p.component}</td><td>{p.channel}</td><td>{p.platform ?? "all"}</td><td>{p.version}</td>
                  <td><Badge value={p.status} /></td><td>{p.rollout_percent}%</td><td>{p.signing_key_id}</td>
                  <td><code title={p.sha256}>{p.sha256.slice(0, 12)}…</code></td><td>{fmtDate(p.released_at ?? p.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="ML model registry" icon={Cpu}>
        <p className="muted">
          A model reaches devices only after its quality gates pass, an owner approves it, and it is signed and published. ML
          findings are always shown as suspicious, never malicious.
        </p>
        <ErrorBox error={models.error} />
        {models.data?.length === 0 && <Empty>No models registered. None has been trained on a licensed dataset yet.</Empty>}
        {models.data && models.data.length > 0 && (
          <table>
            <thead><tr><th>Name</th><th>Status</th><th>Dataset</th><th>Test FPR</th><th>Test recall</th><th>Test AUC</th><th>Gates</th><th>Registered</th></tr></thead>
            <tbody>
              {models.data.map((m) => {
                const ds = ((m.dataset_manifest ?? {}) as Record<string, Record<string, unknown>>).dataset ?? {};
                const gates = ((m.metrics ?? {}) as Record<string, { passed?: boolean; failures?: string[] }>).gates;
                return (
                  <tr key={m.id}>
                    <td>{m.name}</td>
                    <td><Badge value={m.status} /></td>
                    <td>{String(ds.name ?? "—")}{ds.synthetic ? <> <Badge value="synthetic" tone="red" /></> : null}</td>
                    <td>{metric(m.metrics, ["test", "at_threshold", "fpr"])}</td>
                    <td>{metric(m.metrics, ["test", "at_threshold", "recall"])}</td>
                    <td>{metric(m.metrics, ["test", "auc"])}</td>
                    <td title={gates?.failures?.join("\n")}>{gates?.passed ? <Badge value="passed" tone="green" /> : <Badge value="failed" tone="red" />}</td>
                    <td>{fmtDate(m.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
    </Page>
  );
}
