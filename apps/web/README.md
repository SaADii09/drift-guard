# DriftGuard Web (`apps/web`)

Next.js (App Router) frontend for DriftGuard — the Rust-powered Terraform /
Dockerfile / IAM blast-radius analyzer with EPSS risk scoring. Serves on
**port 3190**.

## Commands (Bun only — no npm/npx/node)

```bash
bun install          # install dependencies
bun run dev          # start dev server on http://127.0.0.1:3190
bun run build        # production build (works with the scanner DOWN)
bun run start        # serve the production build on :3190
bun run typecheck    # tsc --noEmit
bun run lint         # eslint . --max-warnings 0
bun run test         # bun test lib (pure-function unit suites)
bun run test:e2e     # playwright test (serial headless Chromium E2E)
```

## Surfaces

| Route | What it does |
|-------|--------------|
| `/` | Dashboard: cold-start banner, scan-root input, attack-path SVG graph, SARIF findings inspector, TerraGoat benchmark card. |
| `GET /api/health` | Proxies `${SCANNER_API_URL}/health` (default `http://127.0.0.1:8190`). |
| `POST /api/scan` | Forwards the JSON body to `/v1/scan` (`{ "path": … }` or `{ "paths": […] }`). |
| `GET /api/graph?path=…` | Proxies `/v1/graph` → `GraphData` (nodes, edges, `shortest_blast_paths`). |
| `GET /api/sarif?path=…` | Proxies `/v1/sarif` → SARIF 2.1.0 JSON. |
| `GET /api/benchmark` | Reads `benchmarks/results.json` fresh (`Cache-Control: no-store`). |

Every proxy route is `force-dynamic`: the browser never talks to the scanner
directly, a sleeping free-tier scanner degrades into a JSON
`503 { "error", "detail" }` instead of an unhandled throw, and each upstream
call gets a 10s `AbortController` deadline plus one retry with ~500ms backoff
(`lib/scanner-api.ts`).

## Layout

- `app/page.tsx` — server component (`export const dynamic = "force-dynamic"`),
  default scan root `benchmarks/fixtures/terragoat-equiv`.
- `app/components/AttackGraphExplorer.tsx` — hand-rolled SVG attack-path graph
  (no d3, no graph library); deterministic layered layout from
  `lib/graph-layout.ts`.
- `app/components/FindingsTable.tsx` — severity chips, count badge, filter /
  sort controls over the pure helpers in `lib/findings.ts`.
- `app/components/BenchmarkCard.tsx` — median/min/max, peak RSS, recall and the
  `reference_not_measured` comparison bars (always labelled
  "reference, not measured"), using the pure formatters in `lib/format.ts`.
- `app/components/ColdStartBanner.tsx` — exponential-backoff health poller
  (`nextHealthDelay` in `lib/backoff.ts`, base 4s, ×2, cap 60s).
- `lib/types.ts` — TypeScript mirrors of the Rust `model.rs` JSON contract.

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `SCANNER_API_URL` | `http://127.0.0.1:8190` | Upstream scanner API the `/api/*` proxy routes target. |

## Tests

`bun run test` (`bun test lib`) covers every pure function (no network, no
DOM): graph layout determinism and isolated-node placement, findings
filter/sort combinations, backoff sequence and cap, byte/ms/percent
formatters, and the scanner proxy (timeout abort, retry, 503 shape). The unit
runner is scoped to `lib` because Bun also collects `*.spec.ts` files, which
belong to the Playwright suite.

## End-to-end tests (Playwright)

`bun run test:e2e` runs the serial headless-Chromium suite in `e2e/`
(`@playwright/test` pinned to exactly `1.65.2`; Chromium resolves from the
shared `%LOCALAPPDATA%\ms-playwright` cache — no `playwright install` needed).
`playwright.config.ts` starts both local servers itself — the Rust scanner on
port 8190 (180s boot timeout for a cold debug `cargo run` build) and this dev
server on 3190 (120s) — reusing already-running ones locally and always
starting a fresh pair in CI. `fullyParallel: false` + `workers: 1` keep the
suite serial per the repo's AGENTS.md; never run it concurrently with another
repo's Playwright run.

Specs: `dashboard`, `attack-graph`, `findings`, `benchmark-card`,
`cold-start-banner` (healthy state only — the shared webServer is serial, so
the down state is not tested), and `error-states` (nonexistent scan root →
the scanner's `404 not_found` JSON relayed through `/api/scan` plus the inline
error state). Assertions use the measured fixture ground truth: 19 findings
(4 Critical / 8 High / 7 Medium) and a 12-node graph over
`benchmarks/fixtures/terragoat-equiv`. Every spec saves its screenshot to the
repo-root `docs/screenshots/` — see `e2e/SCREENSHOTS.md` for the manifest.

`bunx playwright test --list` lists the suite without launching a browser.

## Full repository gate

From the repository root, `bun run scripts/verify.ts` runs every non-E2E
gate (install, typecheck, lint, unit tests, build, `cargo fmt --check`,
`cargo clippy -D warnings`, `cargo test`, `pytest`, TerraGoat benchmark). The
E2E suite owns a separate exclusive slot and is run on its own.