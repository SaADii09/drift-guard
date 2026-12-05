/**
 * Cold-start banner spec (healthy state only).
 *
 * The shared webServer is serial (one scanner, one dev server for the whole
 * suite), and killing the scanner mid-run to exercise the warm-up banner would
 * poison every later spec — so the *down* state is deliberately NOT covered
 * here. The banner's sleep/degrade behaviour is covered deterministically by
 * the unit suite (`lib/__tests__/backoff.test.ts`: 4s base, ×2, 60s cap) and
 * the UI contract is covered by the healthy assertion below.
 *
 * Screenshot: `docs/screenshots/cold-start-banner-healthy.png` — full page
 * with the banner resolved to "API healthy" (no warm-up text).
 */

import { expect, test } from "@playwright/test";
import { screenshotPath } from "./support";

test("cold-start banner resolves to healthy with the scanner up", async ({ page }) => {
  // The banner polls /api/health as soon as it mounts.
  const healthResponse = page.waitForResponse(
    (response) =>
      response.url().includes("/api/health") && response.status() === 200,
  );
  await page.goto("/");
  const response = await healthResponse;
  expect(response.status()).toBe(200);

  const banner = page.locator(".banner--up");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("API healthy");
  await expect(banner).toHaveAttribute("role", "status");

  // No warm-up / cold-start copy is shown while the scanner is up.
  await expect(page.locator(".banner--warm")).toHaveCount(0);
  await expect(page.getByText(/Scanner API is waking up/)).toHaveCount(0);
  await expect(page.getByText(/Checking scanner API/)).toHaveCount(0);

  await page.screenshot({
    path: screenshotPath("cold-start-banner-healthy.png"),
    fullPage: true,
  });
});