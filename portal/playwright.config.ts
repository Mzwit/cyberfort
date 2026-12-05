import { defineConfig, devices } from "@playwright/test";

const python = process.env.CYBERFORT_PYTHON ?? "python";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:4173",
    trace: "off",
    ...devices["Desktop Chrome"],
    viewport: { width: 1400, height: 900 },
    deviceScaleFactor: process.env.SCREENSHOT_DIR ? 2 : 1,
  },
  webServer: [
    { command: `${python} e2e/backend.py`, url: "http://127.0.0.1:8765/healthz", timeout: 120_000, reuseExistingServer: false },
    {
      command: "npx vite build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      timeout: 120_000,
      reuseExistingServer: false,
      env: { CYBERFORT_BACKEND: "http://127.0.0.1:8765" },
    },
  ],
  projects: [
    {
      name: "chromium",
      use: { launchOptions: process.env.PW_CHROMIUM ? { executablePath: process.env.PW_CHROMIUM } : {} },
    },
  ],
});
