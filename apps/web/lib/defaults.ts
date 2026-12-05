/**
 * Shared, dependency-free defaults for the DriftGuard web app.
 *
 * These values are needed by both the server page and client components, so the
 * module deliberately imports nothing (no `node:*`, no `next/*`): importing a
 * server-only module from a client component would fail the production build.
 *
 * Note: a Next.js `page.tsx` / `layout.tsx` / `route.ts` may only export the
 * specific symbols the framework recognises (`default`, `metadata`, `dynamic`,
 * route handlers, ...). An extra named export such as `DEFAULT_SCAN_PATH` makes
 * `.next/types` reject the entry, which is why that constant lives here instead
 * of being re-exported from `app/page.tsx`.
 */

/**
 * Default scan root: the bundled TerraGoat-equivalent vulnerability fixtures
 * that ship in this repository (see `benchmarks/fixtures/terragoat-equiv`).
 */
export const DEFAULT_SCAN_PATH = "benchmarks/fixtures/terragoat-equiv";

/** Scanner API port used when `SCANNER_API_URL` is unset. */
export const DEFAULT_SCANNER_API_URL = "http://127.0.0.1:8190";