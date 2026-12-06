/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The portal talks to the API on the same origin (/api). In development Vite proxies to the
// backend; in production a reverse proxy (deploy/portal) serves both.
const backend = process.env.CYBERFORT_BACKEND ?? "http://127.0.0.1:8000";

export default defineConfig({
  // PORTAL_BASE=/console/ when the public website owns "/" (Dockerfile.hosted).
  base: process.env.PORTAL_BASE ?? "/",
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": { target: backend, changeOrigin: false } } },
  preview: { port: 4173, proxy: { "/api": { target: backend, changeOrigin: false } } },
  build: { sourcemap: false },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
