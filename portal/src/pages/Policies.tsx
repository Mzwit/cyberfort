import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import type { Group, Policy, PolicySettings } from "../api/types";
import { Card, Empty, ErrorBox, Page, fmtDate } from "../components/ui";
import { useApi } from "../components/useApi";
import { ClipboardList, Plus, SlidersHorizontal, Users } from "../components/icons";

// Same defaults as backend PolicySettings.
const DEFAULTS: PolicySettings = {
  realtime_protection: true,
  ransomware_protection: true,
  web_protection: true,
  network_protection: true,
  pua_detection: true,
  usb_autoscan: true,
  allow_user_disable_protection: false,
  auto_quarantine_min_confidence: 0.9,
  quick_scan_cron: "0 12 * * *",
  full_scan_cron: "0 3 * * 0",
  intel_sync_interval_minutes: 60,
  patch_approval: "manual",
  performance_profile: "balanced",
  exclusions: [],
};

const TOGGLES: [keyof PolicySettings, string][] = [
  ["realtime_protection", "Real-time protection"],
  ["ransomware_protection", "Ransomware protection"],
  ["web_protection", "Web protection"],
  ["network_protection", "Network protection"],
  ["pua_detection", "Detect potentially unwanted apps"],
  ["usb_autoscan", "Scan USB drives on insert"],
  ["allow_user_disable_protection", "Let users turn protection off"],
];

export function Policies() {
  const policies = useApi<Policy[]>("/policies");
  const groups = useApi<Group[]>("/groups");
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [s, setS] = useState<PolicySettings>(DEFAULTS);
  const [exclusions, setExclusions] = useState("");
  const [group, setGroup] = useState({ name: "", policy_id: "" });

  async function run(fn: () => Promise<unknown>, after: () => void) {
    try {
      await fn();
      setError(null);
      after();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  function createPolicy(e: FormEvent) {
    e.preventDefault();
    const settings = { ...s, exclusions: exclusions.split("\n").map((x) => x.trim()).filter(Boolean) };
    void run(() => api("/policies", { method: "POST", body: { name, settings } }), () => {
      setName("");
      policies.reload();
    });
  }

  function createGroup(e: FormEvent) {
    e.preventDefault();
    void run(() => api("/groups", { method: "POST", body: { name: group.name, policy_id: group.policy_id || null } }), () => {
      setGroup({ name: "", policy_id: "" });
      groups.reload();
    });
  }

  const policyName = (id: string | null) => policies.data?.find((p) => p.id === id)?.name ?? "default";

  return (
    <Page title="Groups and policies" icon={SlidersHorizontal}>
      <ErrorBox error={error ?? policies.error ?? groups.error} />
      <div className="grid2">
        <Card title="Policies" icon={ClipboardList}>
          {policies.data?.length === 0 && <Empty>No policies yet. Devices use the built-in defaults.</Empty>}
          {policies.data?.map((p) => {
            const st = p.settings as unknown as PolicySettings;
            return (
              <details key={p.id} className="policy">
                <summary>{p.name} <span className="muted">· created {fmtDate(p.created_at)}</span></summary>
                <table className="kv">
                  <tbody>
                    {Object.entries(st).map(([k, v]) => <tr key={k}><th>{k.replace(/_/g, " ")}</th><td>{Array.isArray(v) ? v.join(", ") || "none" : String(v)}</td></tr>)}
                  </tbody>
                </table>
              </details>
            );
          })}
        </Card>
        <Card title="Groups" icon={Users}>
          {groups.data?.length === 0 && <Empty>No groups yet.</Empty>}
          {groups.data && groups.data.length > 0 && (
            <table>
              <thead><tr><th>Name</th><th>Policy</th><th>Created</th></tr></thead>
              <tbody>{groups.data.map((g) => <tr key={g.id}><td>{g.name}</td><td>{policyName(g.policy_id)}</td><td>{fmtDate(g.created_at)}</td></tr>)}</tbody>
            </table>
          )}
          <form className="form-row" onSubmit={createGroup}>
            <input placeholder="Group name" aria-label="Group name" required value={group.name} onChange={(e) => setGroup({ ...group, name: e.target.value })} />
            <select aria-label="Group policy" value={group.policy_id} onChange={(e) => setGroup({ ...group, policy_id: e.target.value })}>
              <option value="">Default policy</option>
              {policies.data?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <button type="submit">Add group</button>
          </form>
        </Card>
      </div>
      <Card title="New policy" icon={Plus}>
        <form onSubmit={createPolicy} className="policy-form">
          <label>Name <input aria-label="Policy name" required value={name} onChange={(e) => setName(e.target.value)} /></label>
          <div className="toggles">
            {TOGGLES.map(([k, label]) => (
              <label key={k} className="inline">
                <input type="checkbox" checked={Boolean(s[k])} onChange={(e) => setS({ ...s, [k]: e.target.checked })} /> {label}
              </label>
            ))}
          </div>
          <div className="form-row">
            <label>Auto-quarantine at confidence ≥ <input type="number" step={0.01} min={0.5} max={1} value={s.auto_quarantine_min_confidence} onChange={(e) => setS({ ...s, auto_quarantine_min_confidence: Number(e.target.value) })} /></label>
            <label>Quick scan (cron) <input value={s.quick_scan_cron ?? ""} onChange={(e) => setS({ ...s, quick_scan_cron: e.target.value || null })} /></label>
            <label>Full scan (cron) <input value={s.full_scan_cron ?? ""} onChange={(e) => setS({ ...s, full_scan_cron: e.target.value || null })} /></label>
            <label>Intel sync (minutes) <input type="number" min={15} max={1440} value={s.intel_sync_interval_minutes} onChange={(e) => setS({ ...s, intel_sync_interval_minutes: Number(e.target.value) })} /></label>
            <label>Patch approval
              <select value={s.patch_approval} onChange={(e) => setS({ ...s, patch_approval: e.target.value as PolicySettings["patch_approval"] })}>
                <option value="manual">Manual</option>
                <option value="auto_critical_kev">Automatic for critical / KEV</option>
                <option value="auto_all_verified">Automatic for all verified</option>
              </select>
            </label>
            <label>Performance
              <select value={s.performance_profile} onChange={(e) => setS({ ...s, performance_profile: e.target.value as PolicySettings["performance_profile"] })}>
                <option value="balanced">Balanced</option>
                <option value="maximum_protection">Maximum protection</option>
                <option value="low_resource">Low resource</option>
                <option value="battery_saver">Battery saver</option>
              </select>
            </label>
          </div>
          <label>Exclusions (one path prefix per line)
            <textarea rows={3} value={exclusions} onChange={(e) => setExclusions(e.target.value)} />
          </label>
          <p className="muted">Only detections the engine reports as malicious (signature or YARA, or another method at very high confidence) are ever auto-quarantined. ML findings never are.</p>
          <button type="submit">Create policy</button>
        </form>
      </Card>
    </Page>
  );
}
