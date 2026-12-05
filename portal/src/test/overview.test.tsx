import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Overview } from "../pages/Overview";

afterEach(() => vi.unstubAllGlobals());

const SUMMARY = {
  generated_at: "2026-12-05T10:00:00Z",
  stale_after_hours: 24,
  devices: { total: 3, active: 2, revoked: 1, by_platform: { windows: 2 }, seen_last_24h: 1, stale: 1 },
  protection: { reporting: 1, no_recent_report: 1, realtime_on: 0, realtime_off: 1, realtime_unknown: 0, integrity_compromised: 0, integrity_warning: 0 },
  threats: { active_by_severity: { high: 1 }, active_total: 1, detected_last_7d: 1 },
  vulnerabilities: { affected_by_severity: { critical: 1 }, affected_total: 1, needs_review: 2, kev_open: 1, devices_affected: 1 },
  scans: { last_7d_by_status: { completed: 4 } },
  top_vulnerabilities: [
    { assessment_id: "a", device_id: "d", hostname: "WS-1", cve_id: "CVE-2024-38063", status: "affected", severity: "critical", risk_score: 91.2, in_cisa_kev: true },
  ],
};

describe("Overview", () => {
  it("shows the reported counts and no composite score", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(SUMMARY), { status: 200 })));
    render(<MemoryRouter><Overview /></MemoryRouter>);
    const stat = await screen.findByText("Active threats");
    expect(within(stat.parentElement!).getByText("1")).toBeInTheDocument();
    expect(screen.getByText("Real-time protection off").previousSibling).toHaveTextContent("1");
    const row = screen.getByText("CVE-2024-38063").closest("tr")!;
    expect(within(row).getByText("KEV")).toBeInTheDocument();
    expect(within(row).getByText("91")).toBeInTheDocument();
    expect(screen.queryByText(/security score/i)).toBeNull();
  });

  it("shows the API error instead of numbers", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail: "Missing permission: devices:read" }), { status: 403 })));
    render(<MemoryRouter><Overview /></MemoryRouter>);
    expect(await screen.findByRole("alert")).toHaveTextContent("Missing permission");
    expect(screen.queryByText("Active threats")).toBeNull();
  });
});
