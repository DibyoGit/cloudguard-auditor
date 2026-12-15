import path from "node:path";
import { expect, test } from "@playwright/test";

const SAMPLES = path.resolve(__dirname, "../../samples/insecure");

test("register, upload configuration files, review findings and download the report", async ({ page }) => {
  const email = `e2e-${Date.now()}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Company / team").fill("E2E Consultancy");
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Password").fill("E2ePassw0rd!");
  await page.getByRole("button", { name: "Create account" }).click();

  await expect(page).toHaveURL(/\/scans\/new/);
  await page.locator('input[type="file"]').setInputFiles([
    path.join(SAMPLES, "Dockerfile"),
    path.join(SAMPLES, "k8s", "deployment.yaml"),
    path.join(SAMPLES, "terraform", "main.tf"),
    path.join(SAMPLES, ".gitlab-ci.yml"),
  ]);
  await page.getByRole("button", { name: "Analyze" }).click();

  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]+$/);
  await expect(page.getByRole("button", { name: "Download PDF report" })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("tab", { name: /Findings \(\d+\)/ })).toBeVisible();
  await page.screenshot({ path: "test-results/scan.png", fullPage: true });

  await page.getByText("Privileged container", { exact: false }).first().click();
  await expect(page.getByText("Suggested configuration").first()).toBeVisible();

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download PDF report" }).click();
  expect((await download).suggestedFilename()).toMatch(/\.pdf$/);

  await page.getByRole("tab", { name: "Corrected configurations" }).click();
  await expect(page.getByText("USER app").first()).toBeVisible();

  await page.goto("/dashboard");
  await expect(page.getByText("Security overview")).toBeVisible();
  await page.screenshot({ path: "test-results/dashboard.png", fullPage: true });
});
