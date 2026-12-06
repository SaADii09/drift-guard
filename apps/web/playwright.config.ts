/**
 * Playwright configuration for the DriftGuard web dashboard E2E suite.
 *
 * House rules this config encodes (see `AGENTS.md`):
 *
 * - **Serial execution only**: `fullyParallel: false` + `workers: 1`. The
 *   dashboard is a single shared dev server plus a single shared scanner
 *   process, so specs never race each other (or another repo's Playwright
 *   run) for the ports / fixtures.
 * - **Headless Chromium from the shared cache**: `@playwright/test` is pinned
 *   to exactly `1.65.2` in `package.json`, and no custom browser path is set,
 *   so Playwright resolves chromium revision 1255 from the default
 *   `%LOCALAPPDATA%\ms-playwright` cache. `playwright install` is never run
 *   by this suite.
 * - **Two local servers, started on demand**: the Rust scanner
 *   (`driftguard serve --port 8190`, generous timeout for a debug `cargo run`
 *   build) and the Next.js dev server on port 3190. `reuseExistingServer`
 *   reuses an already-running scanner locally but always starts a fresh pair
 *   in CI.
 *
 * Run from this directory (`apps/web`):  `bun run test:e2e`
 * or `bunx playwright test`.
 */

import { defineConfig } from "@playwright/test";

/** Scanner API port the dashboard's `/api/*` proxy routes target. */
const SCANNER_PORT = 8190;

/** Web dashboard port (see `apps/web/package.json` `dev` script). */
const WEB_PORT = 3190;

export default defineConfig({
  testDir: "./e2e",

  // Serial by design: one worker, no parallel files (AGENTS.md rule).
  fullyParallel: false,
  workers: 1,
  retries: 0,

  // A dev-mode Next.js page load plus the scanner's first scan can be slow on
  // a cold cache; 60s per test is generous and still fails loudly.
  timeout: 60_000,
  expect: { timeout: 10_000 },

  reporter: [["list"]],

  use: {
    browserName: "chromium",
    headless: true,
    viewport: { width: 1440, height: 900 },
    baseURL: `http://127.0.0.1:${WEB_PORT}`,
    // All artefacts are written explicitly by the specs; no per-test capture.
    screenshot: "off",
    video: "off",
    trace: "off",
  },

  projects: [
    {
      // The canonical desktop capture — runs the full suite and writes the six
      // baseline screenshots (names unchanged since the pre-rebuild suite).
      name: "chromium",
      use: {
        browserName: "chromium",
        headless: true,
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      // Task #23 Stage 3: tablet and mobile run the responsive-overflow spec
      // only, so the six named screenshots keep their desktop meaning while
      // every viewport still gets the `scrollWidth <= innerWidth` assertion.
      name: "tablet",
      use: {
        browserName: "chromium",
        headless: true,
        viewport: { width: 768, height: 1024 },
      },
      // Both contract specs run at every viewport; the six baseline
      // screenshot specs stay desktop-only so their captures keep one meaning.
      testMatch: /responsive-overlap\.spec\.ts|interaction-a11y\.spec\.ts/,
    },
    {
      name: "mobile",
      use: {
        browserName: "chromium",
        headless: true,
        viewport: { width: 390, height: 844 },
      },
      testMatch: /responsive-overlap\.spec\.ts|interaction-a11y\.spec\.ts/,
    },
  ],

  outputDir: "test-results",

  webServer: [
    {
      // Rust scanner: `cargo run` compiles the debug binary on first run, so
      // the boot timeout is sized for a cold debug build.
      command: `cargo run --manifest-path ../../services/scanner-rs/Cargo.toml --bin driftguard -- serve --port ${SCANNER_PORT}`,
      url: `http://127.0.0.1:${SCANNER_PORT}/health`,
      reuseExistingServer: !process.env.CI,
      timeout: 180_000,
      stdout: "pipe",
      stderr: "pipe",
    },
    {
      // Production artefact, not dev: the playbook (§5.2) requires screenshots
      // and measurements from a built `next start` server — dev-mode CSS
      // injection causes a style-less first paint that inflates CLS and is not
      // what ships. The build runs as part of the webServer command so a fresh
      // checkout needs no separate step.
      command: `bun run build && bun run start -p ${WEB_PORT}`,
      url: `http://127.0.0.1:${WEB_PORT}`,
      reuseExistingServer: !process.env.CI,
      timeout: 240_000,
      stdout: "pipe",
      stderr: "pipe",
    },
  ],
});