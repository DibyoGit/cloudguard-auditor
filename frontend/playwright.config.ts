import { defineConfig } from "@playwright/test";

// Expects the API on :8000 and the frontend on :3000 (see README "End-to-end tests").
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  use: { baseURL: process.env.E2E_BASE_URL ?? "http://localhost:3000", trace: "retain-on-failure" },
});
