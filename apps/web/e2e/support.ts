/**
 * Shared helpers for the DriftGuard dashboard E2E specs.
 *
 * Not a spec file (Playwright only collects `*.spec.ts` under `e2e/`), and not
 * a unit test (`bun test` only runs the `lib/__tests__` suites), so this module
 * is imported by the specs and executed only inside the Playwright runner.
 */

import { expect, type Locator, type Page } from "@playwright/test";

/**
 * The dashboard's default scan root: the bundled TerraGoat-equivalent fixture
 * set (`benchmarks/fixtures/terragoat-equiv`, see `lib/defaults.ts`).
 */
export const DEFAULT_SCAN_ROOT = "benchmarks/fixtures/terragoat-equiv";

/**
 * A scan root that deliberately does not exist — used by the error-state spec.
 */
export const MISSING_SCAN_ROOT = "benchmarks/fixtures/terragoat-does-not-exist";

/**
 * Ground truth measured with the release scanner binary over the bundled
 * fixture set (`driftguard scan benchmarks/fixtures/terragoat-equiv --json`):
 * 19 findings (4 Critical / 8 High / 7 Medium) and a 12-node resource graph.
 */
export const EXPECTED_FINDINGS = 19;
export const EXPECTED_CRITICAL_FINDINGS = 4;
export const EXPECTED_GRAPH_NODES = 12;

/**
 * Screenshots are written to the repo-root `docs/screenshots/` directory so
 * they land in git. The e2e process cwd is `apps/web`, so `../../` is the
 * repository root (verified: `apps/web/../../docs/screenshots` == repo-root
 * `docs/screenshots`).
 */
export const SCREENSHOT_DIR = "../../docs/screenshots/";

/** Absolute path a screenshot argument must resolve to from `apps/web`. */
export function screenshotPath(name: string): string {
  return `${SCREENSHOT_DIR}${name}`;
}

/** The dashboard panel (`section.panel`) whose `h2.panel-title` is `title`. */
export function panel(page: Page, title: string): Locator {
  return page
    .locator("section.panel")
    .filter({ has: page.locator("h2.panel-title", { hasText: title }) });
}

/**
 * Loads the dashboard and waits for the initial (scanner-backed) data so a
 * spec never screenshots a loading skeleton. No arbitrary sleeps: the wait is
 * anchored on the real 19-finding badge the findings panel renders once the
 * scan response has been merged into the table.
 */
export async function gotoDashboardLoaded(page: Page): Promise<void> {
  await page.goto("/");
  await expect(page.getByText(`${EXPECTED_FINDINGS} findings / ${EXPECTED_FINDINGS} total`)).toBeVisible();
}

/** The findings table body rows. */
export function findingRows(page: Page): Locator {
  return page.locator("table.table tbody tr");
}

/** The findings count badge, e.g. "19 findings / 19 total". */
export function findingsBadge(page: Page): Locator {
  return page.locator(".panel-meta .badge").first();
}