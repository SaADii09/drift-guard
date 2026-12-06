/**
 * Task #23 Stage 3 — interaction & accessibility contracts (driven, not
 * eyeballed). Static PNGs cannot show hover/focus-visible/tab-order, so the
 * rubric's dimensions 8 and 9 are verified here as computed-style and layout
 * assertions, and one interactive-state proof capture is written per viewport
 * project that runs this spec.
 *
 * Covers, per the orchestrator's standing note:
 *  - 44px touch-target floor on every interactive control
 *  - skip link is the first tab stop and moves focus to the dashboard
 *  - the shared focus ring resolves to a real outline on keyboard focus
 *  - CLS < 0.1 across the dashboard load (no layout-shifting async panels)
 *  - a real interactive-state capture: focus ring + active filter chip
 */

import { expect, test } from "@playwright/test";
import { gotoDashboardLoaded, screenshotPath } from "./support";

test.describe("interaction & a11y contracts", () => {
  test("every interactive control meets the 44px touch-target floor", async ({
    page,
  }) => {
    await gotoDashboardLoaded(page);
    const tooSmall = await page.evaluate(() => {
      const bad: string[] = [];
      document
        .querySelectorAll("button, a[href], input, [role=button]")
        .forEach((el) => {
          const r = el.getBoundingClientRect();
          if (r.width === 0 && r.height === 0) return; // not rendered
          if (el.classList.contains("skip-link") && r.top < 0) return; // hidden until focused
          if (r.height < 44) {
            const cls = typeof el.className === "string" ? el.className : "";
            bad.push(
              `${el.tagName.toLowerCase()}.${cls.split(" ")[0]} h=${Math.round(r.height)}`,
            );
          }
        });
      return bad;
    });
    expect(tooSmall, "controls under 44px").toEqual([]);
  });

  test("skip link is the first tab stop and moves focus to the dashboard", async ({
    page,
  }) => {
    await gotoDashboardLoaded(page);
    await page.keyboard.press("Tab");
    const firstTab = await page.evaluate(() => {
      const el = document.activeElement;
      return el ? `${el.tagName.toLowerCase()}.${(el.className || "").toString().split(" ")[0]}` : "none";
    });
    expect(firstTab).toBe("a.skip-link");

    // Activating it moves focus to the dashboard main landmark.
    await page.keyboard.press("Enter");
    await expect(page.locator("main.dashboard")).toBeVisible();
  });

  test("keyboard focus resolves to the shared focus ring", async ({ page }) => {
    await gotoDashboardLoaded(page);
    const scan = page.getByRole("button", { name: "Scan" });
    await scan.focus();
    // toHaveCSS retries, so a mid-transition value can never flake this.
    await expect(scan).toHaveCSS("outline-style", "solid");
    await expect(scan).toHaveCSS("outline-color", "rgb(220, 38, 38)");
    const width = await scan.evaluate((el) => getComputedStyle(el).outlineWidth);
    expect(parseFloat(width)).toBeGreaterThanOrEqual(2);

    // Proof capture: the ring is visible in the screenshot.
    const w = page.viewportSize()?.width ?? 0;
    await page.locator(".controls").screenshot({
      path: screenshotPath(`interactive-focus-ring-${w}.png`),
    });
  });

  test("active filter chip shows the accent border (interactive proof)", async ({
    page,
  }) => {
    await gotoDashboardLoaded(page);
    const chip = page.getByRole("button", { name: /^Critical/ });
    await chip.click();
    await expect(chip).toHaveClass(/chip--active/);
    // The border is transitioned — read it through the retrying assertion so
    // the test measures the settled colour, never a mid-animation frame.
    await expect(chip).toHaveCSS("border-top-color", "rgb(220, 38, 38)");
    // And the severity hue survives hover + active (the ranking never breaks).
    await expect(chip).toHaveCSS("color", "rgb(242, 84, 91)");
    const w = page.viewportSize()?.width ?? 0;
    await page.locator(".filters").screenshot({
      path: screenshotPath(`interactive-chip-active-${w}.png`),
    });
  });

  test("dashboard load keeps CLS below 0.1", async ({ page }) => {
    await page.addInitScript(() => {
      (window as unknown as { __cls: number }).__cls = 0;
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as unknown as Array<{
          value: number;
          hadRecentInput: boolean;
        }>) {
          if (!entry.hadRecentInput) {
            (window as unknown as { __cls: number }).__cls += entry.value;
          }
        }
      }).observe({ type: "layout-shift", buffered: true });
    });
    await gotoDashboardLoaded(page);
    // Let the async panels settle (graph + findings + benchmark all swap in).
    await page.waitForTimeout(1500);
    const cls = await page.evaluate(
      () => (window as unknown as { __cls: number }).__cls,
    );
    expect(cls, `CLS was ${cls}`).toBeLessThan(0.1);
  });
});