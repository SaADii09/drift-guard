/**
 * Findings inspector spec.
 *
 * Asserts the real fixture data end to end: 19 findings in the table, the
 * severity-chip filter narrowing to the 4 Critical rows, and the rule-id
 * filter narrowing to the 2 DG008 rows (measured with the release scanner
 * binary over `benchmarks/fixtures/terragoat-equiv`).
 *
 * Screenshot: `docs/screenshots/findings.png` — full page, captured with the
 * CRITICAL severity chip filter active (4 of 19 rows visible).
 */

import { expect, test } from "@playwright/test";
import {
  EXPECTED_CRITICAL_FINDINGS,
  EXPECTED_FINDINGS,
  findingRows,
  findingsBadge,
  gotoDashboardLoaded,
  panel,
  screenshotPath,
} from "./support";

test("findings table lists and filters the fixture findings", async ({ page }) => {
  await gotoDashboardLoaded(page);

  const findings = panel(page, "Findings");
  const rows = findingRows(page);

  // All 19 fixture findings are listed.
  await expect(findingsBadge(page)).toHaveText(
    `${EXPECTED_FINDINGS} findings / ${EXPECTED_FINDINGS} total`,
  );
  await expect(rows).toHaveCount(EXPECTED_FINDINGS);

  // Severity filter: the CRITICAL chip narrows the table to the 4 critical rows.
  const criticalChip = findings.getByRole("button", { name: /^Critical/ });
  await criticalChip.click();
  await expect(criticalChip).toHaveAttribute("aria-pressed", "true");
  await expect(findingsBadge(page)).toHaveText(
    `${EXPECTED_CRITICAL_FINDINGS} findings / ${EXPECTED_FINDINGS} total`,
  );
  await expect(rows).toHaveCount(EXPECTED_CRITICAL_FINDINGS);
  await expect(rows.locator(".sev-chip--critical")).toHaveCount(
    EXPECTED_CRITICAL_FINDINGS,
  );

  // Screenshot is intentionally taken with the CRITICAL filter active.
  await page.screenshot({ path: screenshotPath("findings.png"), fullPage: true });

  // Clearing the filters restores the full table.
  await findings.getByRole("button", { name: "Clear filters" }).click();
  await expect(rows).toHaveCount(EXPECTED_FINDINGS);

  // Rule-id filter: DG008 matches exactly the two unencrypted-volume findings.
  await findings.getByLabel("Rule", { exact: true }).fill("DG008");
  await expect(findingsBadge(page)).toHaveText(
    `2 findings / ${EXPECTED_FINDINGS} total`,
  );
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("DG008");
});