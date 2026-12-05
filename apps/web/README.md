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
bun run test         # bun test (pure-function unit suites)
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

`bun test` covers every pure function (no network, no DOM): graph layout
determinism and isolated-node placement, findings filter/sort combinations,
backoff sequence and cap, byte/ms/percent formatters, and the scanner proxy
(timeout abort, retry, 503 shape).