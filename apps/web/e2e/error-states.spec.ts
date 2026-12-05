/**
 * Error-state spec.
 *
 * Types a scan root that does not exist and submits the scan form. The web
 * app's proxy relays the scanner's JSON error verbatim, so the error surface
 * is the real `404 not_found` payload plus the inline error state of both
 * data panels (no crash, no blank screen).
 *
 * Screenshot: `docs/screenshots/error-state.png` — full page showing the
 * API error state for the nonexistent scan root.
 */

import { expect, test } from "@playwright/test";
import { gotoDashboardLoaded, MISSING_SCAN_ROOT, screenshotPath } from "./support";

test("a nonexistent scan root shows the API error surface", async ({ page }) => {
  await gotoDashboardLoaded(page);

  await page.locator("#scan-root").fill(MISSING_SCAN_ROOT);

  const scanResponse = page.waitForResponse(
    (response) =>
      response.url().includes("/api/scan") &&
      response.request().method() === "POST" &&
      response.status() === 404,
  );
  await page.getByRole("button", { name: "Scan" }).click();

  // The scanner's 404 JSON is relayed through the proxy verbatim.
  const response = await scanResponse;
  expect(response.status()).toBe(404);
  const payload = (await response.json()) as { error?: string; detail?: string };
  expect(payload.error).toBe("not_found");
  expect(typeof payload.detail).toBe("string");

  // Both panels render their inline error state with the scanner's detail.
  await expect(page.getByText(/Findings unavailable/)).toBeVisible();
  await expect(page.getByText(/Graph unavailable/)).toBeVisible();

  // The scan root made it into the URL (the dashboard re-rendered).
  await expect(page).toHaveURL(new RegExp(`\\?path=${MISSING_SCAN_ROOT.replace(/\//g, "%2F")}`));

  await page.screenshot({ path: screenshotPath("error-state.png"), fullPage: true });
});