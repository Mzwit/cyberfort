import { expect, test, type APIRequestContext, type Page } from "@playwright/test";

const API = "http://127.0.0.1:8765/api/v1";
const PASSWORD = "Correct-Horse-Battery-9";
const owner = `owner-${Date.now()}@example.com`;
const analyst = `analyst-${Date.now()}@example.com`;
const EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/** Seeds an organisation and one device whose agent reports a detection, through the real API. */
async function seed(request: APIRequestContext) {
  const reg = await request.post(`${API}/auth/register`, { data: { organisation_name: "E2E Org", email: owner, password: PASSWORD } });
  expect(reg.status(), await reg.text()).toBe(201);
  const h = { Authorization: `Bearer ${(await reg.json()).access_token}` };
  const tok = await request.post(`${API}/enrollment-tokens`, { headers: h, data: { label: "e2e", max_uses: 1, expires_in_hours: 1 } });
  const enroll = await request.post(`${API}/agent/enroll`, {
    data: {
      enrollment_token: (await tok.json()).token, platform: "windows", hostname: "WS-E2E", os_name: "Windows 11 Pro",
      os_version: "10.0.26100", os_build: "24H2", architecture: "x64", agent_version: "0.1.0",
    },
  });
  expect(enroll.status(), await enroll.text()).toBe(201);
  const { device_id, device_secret } = await enroll.json();
  const dt = await request.post(`${API}/agent/token`, { data: { device_id, device_secret } });
  const dh = { Authorization: `Bearer ${(await dt.json()).access_token}` };
  expect((await request.post(`${API}/agent/heartbeat`, { headers: dh, data: { agent_version: "0.1.0", protection: { realtime_protection: false, device_integrity: "ok" } } })).status()).toBe(200);
  const start = new Date(Date.now() - 60_000).toISOString();
  const scan = await request.post(`${API}/agent/scans`, {
    headers: dh,
    data: {
      client_scan_id: "e2e-1", scan_type: "quick", status: "completed", started_at: start, finished_at: new Date().toISOString(),
      objects_scanned: 42, engine_version: "0.1.0", signature_version: "1",
      results: [{
        object_path: "C:\\Users\\e2e\\Downloads\\eicar.com", sha256: EICAR_SHA256, verdict: "malicious", detection_method: "signature",
        threat_name: "EICAR-Test-File", confidence: 1.0,
        threat: { threat_name: "EICAR-Test-File", severity: "high", detection_method: "signature", confidence: 1.0, action_taken: "none",
                  explanation: "SHA-256 matches the EICAR anti-malware test file" },
      }],
    },
  });
  expect(scan.status(), await scan.text()).toBe(201);
}

/** Optional screenshots for documentation (SCREENSHOT_DIR=...). */
async function shot(page: Page, name: string) {
  if (process.env.SCREENSHOT_DIR) await page.screenshot({ path: `${process.env.SCREENSHOT_DIR}/${name}.png`, fullPage: true });
}

async function signIn(page: Page, email: string) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ request }) => seed(request));

test("owner sees reported facts, triages a threat and the audit chain verifies", async ({ page }) => {
  await signIn(page, owner);
  const stat = (label: string) => page.locator(".stat", { hasText: label }).locator(".stat-value");
  await expect(stat("Active devices")).toHaveText("1");
  await expect(stat("Active threats")).toHaveText("1");
  await expect(stat("Real-time protection off")).toHaveText("1");

  // The refresh token is an httpOnly cookie: invisible to page scripts and absent from web storage.
  const exposed = await page.evaluate(() => document.cookie + JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(exposed).not.toMatch(/cf_refresh|refresh_token/);
  const cookie = (await page.context().cookies()).find((c) => c.name === "cf_refresh");
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.sameSite).toBe("Strict");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible(); // session survives reload
  await shot(page, "overview");

  await page.getByRole("link", { name: "Devices" }).click();
  await page.getByRole("link", { name: "WS-E2E" }).click();
  await expect(page.getByRole("heading", { name: "WS-E2E" })).toBeVisible();
  await expect(page.locator("tr", { hasText: "Real-time protection" }).getByText("off")).toBeVisible();
  await shot(page, "device");
  const row = page.locator("tr", { hasText: "EICAR-Test-File" });
  await expect(row.getByText("active")).toBeVisible();
  page.once("dialog", (d) => void d.accept("deleted by e2e test"));
  await row.getByRole("button", { name: "Mark removed" }).click();
  await expect(row.getByText("removed")).toBeVisible();

  await page.getByRole("link", { name: "Overview" }).click();
  await expect(stat("Active threats")).toHaveText("0");

  await page.getByRole("link", { name: "Enrolment" }).click();
  await page.getByLabel("Token label").fill("Finance laptops");
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByTestId("enrollment-token")).not.toBeEmpty();
  await expect(page.locator("tr", { hasText: "Finance laptops" })).toBeVisible();

  await page.getByRole("link", { name: "Users" }).click();
  await page.getByLabel("New user email").fill(analyst);
  await page.getByLabel("New user password").fill(PASSWORD);
  await page.getByLabel("New user role").selectOption("analyst");
  await page.getByRole("button", { name: "Add user" }).click();
  await expect(page.locator("tr", { hasText: analyst })).toBeVisible();

  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText("threat.update_status").first()).toBeVisible();
  await page.getByRole("button", { name: "Verify hash chain" }).click();
  await expect(page.getByText(/every entry links to the previous one/)).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});

test("analyst navigation is limited to their role", async ({ page }) => {
  await signIn(page, analyst);
  await expect(page.getByRole("link", { name: "Threats" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Enrolment" })).toHaveCount(0);
  await page.goto("/admin/audit");
  await expect(page.getByRole("heading", { name: "Not permitted" })).toBeVisible();
});

test("wrong password shows the API's error", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Email").fill(owner);
  await page.getByLabel("Password").fill("not-the-password-123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await shot(page, "login");
});
