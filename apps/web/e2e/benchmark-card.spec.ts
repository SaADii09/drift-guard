/**
 * TerraGoat benchmark card spec.
 *
 * `benchmarks/results.json` is read fresh on every request, so the exact
 * latency figures change whenever the benchmark harness is re-run — this spec
 * asserts the *shape* of the card (measured ms figures, a recall percentage,
 * and the strictly-labelled reference rows) instead of volatile numbers.
 * The reference rows must keep the exact "reference, not measured" label the
 * data itself carries for Trivy / Checkov (they were never measured here).
 *
 * Screenshot: `docs/screenshots/benchmark-card.png` — the benchmark card panel.
 */

import { expect, test } from "@playwright/test";
import { panel, screenshotPath } from "./support";

test("benchmark card shows measured figures and labelled reference rows", async ({ page }) => {
  await page.goto("/");

  const card = panel(page, "TerraGoat Benchmark");
  await expect(card).toBeVisible();

  // The card only renders figures once the results payload has loaded.
  const median = card.locator(".stat", { hasText: "Median" }).locator("dd");
  await expect(median).toHaveText(/^\d+(\.\d+)? ms$/);

  // Recall for the bundled fixture baseline is 100% (19/19 true positives).
  const recall = card.locator(".stat", { hasText: "Recall" }).locator("dd");
  await expect(recall).toHaveText("100%");
  await expect(card.getByText("19 true positives")).toBeVisible();

  // Timing rows: DriftGuard is measured; Trivy and Checkov are references.
  await expect(card.locator(".bench-tag--measured")).toHaveCount(1);
  await expect(card.locator(".bench-tag--measured")).toHaveText("measured");

  const referenceTags = card.locator(".bench-tag--reference");
  await expect(referenceTags).toHaveCount(2);
  await expect(referenceTags.nth(0)).toHaveText("reference, not measured");
  await expect(referenceTags.nth(1)).toHaveText("reference, not measured");

  // The raw reference strings are shown verbatim, never fabricated. Scoped to
  // `.bench-value` because the footnote also quotes these figures (a bare
  // getByText would resolve to two elements and trip strict mode).
  await expect(card.locator(".bench-value", { hasText: "<1s" })).toBeVisible();
  await expect(card.locator(".bench-value", { hasText: "~5-6s" })).toBeVisible();

  await card.screenshot({ path: screenshotPath("benchmark-card.png") });
});