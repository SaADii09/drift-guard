# DriftGuard UI Screenshots (`docs/screenshots/`)

Captured by the Step 7 headless Playwright E2E suite (`apps/web/e2e/*.spec.ts`) against the
live dashboard (web `:3190` + scanner API `:8190`, serial `--workers=1`, shared
`%LOCALAPPDATA%\ms-playwright` chromium-1255 cache). Each PNG below is produced by a spec in
`apps/web/e2e/` and asserted against real engine output before it is written.

| File | Spec | What it shows |
|---|---|---|
| `dashboard.png` | `dashboard.spec.ts` | Full dashboard: title "DriftGuard — Attack-Path Explorer", the three panels (Attack-Path Graph / Findings / TerraGoat Benchmark), and the default scan-root input (`benchmarks/fixtures/terragoat-equiv`). |
| `attack-graph.png` | `attack-graph.spec.ts` | The Attack-Path Graph panel: SVG nodes rendered by the deterministic layered layout for the bundled fixtures (12 nodes). |
| `findings.png` | `findings.spec.ts` | The Findings table over the bundled fixtures (19 findings; filter chips + rule/file free-text filters exercised). |
| `benchmark-card.png` | `benchmark-card.spec.ts` | The TerraGoat Benchmark card: median/min/max ms, peak RSS (MB), recall, with the Trivy/Checkov comparison rows labeled "reference, not measured". |
| `cold-start-banner-healthy.png` | `cold-start-banner.spec.ts` | The cold-start warm-up banner resolved to "scanner API healthy" (polling backoff settled). |
| `error-state.png` | `error-states.spec.ts` | The API error surface rendered for a nonexistent scan path (400/404 `{error, detail}`). |

Regenerate with (from `apps/web/`, scanner API on `:8190`):

```bash
bunx playwright test --workers=1
```

Screenshots are uploaded as CI artifacts by `.github/workflows/ci.yml` (job `e2e`) with
`if-no-files-found: warn`.