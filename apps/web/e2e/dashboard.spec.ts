/**
 * Dashboard shell smoke test.
 *
 * Loads `/` against the shared dev server + scanner started by
 * `playwright.config.ts` and asserts the shell renders with real data:
 * title, the three panels, and the default scan-root input value.
 *
 * Screenshot: `docs/screenshots/dashboard.png` — the full page, after the
 * panels have finished loading.
 */

import { expect, test } from "@playwright/test";
import {
  DEFAULT_SCAN_ROOT,
  EXPECTED_FINDINGS,
  gotoDashboardLoaded,
  panel,
  screenshotPath,
} from "./support";

test("dashboard renders the attack-path explorer shell", async ({ page }) => {
  await gotoDashboardLoaded(page);

  await expect(page).toHaveTitle("DriftGuard — Attack-Path Explorer");
  await expect(
    page.getByRole("heading", { name: "DriftGuard — Attack-Path Explorer", level: 1 }),
  ).toBeVisible();

  // The three dashboard panels render their headings.
  await expect(panel(page, "Attack-Path Graph")).toBeVisible();
  await expect(panel(page, "Findings")).toBeVisible();
  await expect(panel(page, "TerraGoat Benchmark")).toBeVisible();

  // The scan-root input is seeded with the bundled fixture root.
  await expect(page.locator("#scan-root")).toHaveValue(DEFAULT_SCAN_ROOT);

  // The panels really fetched scanner data (not the loading skeleton).
  await expect(
    page.getByText(`${EXPECTED_FINDINGS} findings / ${EXPECTED_FINDINGS} total`),
  ).toBeVisible();

  await page.screenshot({ path: screenshotPath("dashboard.png"), fullPage: true });
});