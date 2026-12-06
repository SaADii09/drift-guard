/**
 * Task #23 Stage 3 — responsive-overflow guard (the missing E2E assertion).
 *
 * The design audit recorded that this suite had no `scrollWidth <= innerWidth`
 * check on any viewport, which meant the responsiveness rubric dimension could
 * never regress because it was never tested. This spec closes that gap and runs
 * under all three viewport projects (chromium 1440 / tablet 768 / mobile 390
 * from `playwright.config.ts`).
 *
 * Per-viewport proof screenshots are written with viewport-suffixed names so
 * they never collide with the six baseline screenshots the other specs write.
 */

import { expect, test } from "@playwright/test";
import {
  findingsBadge,
  gotoDashboardLoaded,
  panel,
  screenshotPath,
} from "./support";

/** Horizontal-overflow slack: a single rounding pixel is tolerated. */
const OVERFLOW_SLACK_PX = 1;

async function horizontalOverflowPx(page: import("@playwright/test").Page) {
  return page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
}

/** Asserts the page cannot scroll horizontally at the current viewport. */
async function expectNoHorizontalOverflow(
  page: import("@playwright/test").Page,
  label: string,
) {
  const overflow = await horizontalOverflowPx(page);
  expect(
    overflow,
    `${label} overflows horizontally by ${overflow}px`,
  ).toBeLessThanOrEqual(OVERFLOW_SLACK_PX);
}

/** Viewport width of the running project, used in proof filenames. */
function viewportWidth(page: import("@playwright/test").Page) {
  const size = page.viewportSize();
  return size ? size.width : 0;
}

test.describe("responsive overflow guard", () => {
  test("dashboard, findings, graph and benchmark never overflow horizontally", async ({
    page,
  }) => {
    const width = viewportWidth(page);
    await gotoDashboardLoaded(page);

    // 1. Full dashboard at this viewport.
    await expectNoHorizontalOverflow(page, `dashboard @ ${width}`);
    await page.screenshot({
      path: screenshotPath(`responsive-dashboard-${width}.png`),
      fullPage: true,
    });

    // 2. Findings panel with a filter active — the dense table is the most
    //    overflow-prone surface (long Windows paths, six columns).
    const findings = panel(page, "Findings");
    await findings.getByRole("button", { name: /^Critical/ }).click();
    await expect(findingsBadge(page)).toHaveText("4 findings / 19 total");
    await expectNoHorizontalOverflow(page, `filtered findings @ ${width}`);
    await findings.screenshot({
      path: screenshotPath(`responsive-findings-${width}.png`),
    });

    // 3. Attack-graph panel — the SVG centrepiece must survive 390px.
    const graph = panel(page, "Attack-Path Graph");
    await expect(graph.locator("svg.graph-svg")).toBeVisible();
    await expectNoHorizontalOverflow(page, `attack graph @ ${width}`);
    await graph.screenshot({
      path: screenshotPath(`responsive-graph-${width}.png`),
    });

    // 4. Benchmark card — stat tiles and bars must reflow, not overflow.
    const benchmark = panel(page, "TerraGoat Benchmark");
    await expect(benchmark.getByText("Median", { exact: true })).toBeVisible();
    await expectNoHorizontalOverflow(page, `benchmark @ ${width}`);
    await benchmark.screenshot({
      path: screenshotPath(`responsive-benchmark-${width}.png`),
    });
  });

  test("error state never overflows horizontally", async ({ page }) => {
    const width = viewportWidth(page);
    await page.goto("/?path=benchmarks/fixtures/terragoat-does-not-exist");

    // The designed error state (role="alert") must appear, and the page must
    // still not scroll sideways.
    await expect(page.locator(".state--error").first()).toBeVisible();
    await expectNoHorizontalOverflow(page, `error state @ ${width}`);
    await page.screenshot({
      path: screenshotPath(`responsive-error-state-${width}.png`),
      fullPage: true,
    });
  });
});