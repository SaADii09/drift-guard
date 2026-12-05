# DriftGuard E2E Screenshots — manifest

Every Playwright spec in this directory writes its screenshot to the **repo-root**
`docs/screenshots/` directory (not `apps/web/...`) so the images land in git.

Path resolution: the e2e process runs with cwd `apps/web`, so the relative
argument `../../docs/screenshots/<name>.png` resolves to
`<repo-root>/docs/screenshots/<name>.png`
(`apps/web/../../docs/screenshots` == repo-root `docs/screenshots`). The
constant `SCREENSHOT_DIR` in `e2e/support.ts` is the single place that prefix
is defined.

| Screenshot | Spec | Scope | What it shows |
|------------|------|-------|---------------|
| `dashboard.png` | `dashboard.spec.ts` | full page | The dashboard loaded with the default scan root: cold-start banner resolved, scan-root input holding `benchmarks/fixtures/terragoat-equiv`, and the Attack-Path Graph / Findings / TerraGoat Benchmark panels with real fixture data (19 findings). |
| `attack-graph.png` | `attack-graph.spec.ts` | graph panel element | The deterministic layered SVG for the bundled fixtures: 12 resource nodes, 0 edges, 0 blast paths (the fixtures are standalone resources with only dangling references), all nodes styled as isolated, plus the legend swatches for origin / blast-path styling. |
| `findings.png` | `findings.spec.ts` | full page | The findings inspector with the **CRITICAL severity chip filter active** — 4 of 19 rows visible, badge reading "4 findings / 19 total" (labelled per spec instructions). |
| `benchmark-card.png` | `benchmark-card.spec.ts` | benchmark card panel | TerraGoat benchmark card: median/min/max/mean ms, peak RSS, 100% recall (19 true positives, 0 false negatives / false positives), the measured DriftGuard bar and the two reference bars carrying the exact "reference, not measured" label (Trivy `<1s`, Checkov `~5-6s`). |
| `cold-start-banner-healthy.png` | `cold-start-banner.spec.ts` | full page | The cold-start banner resolved to "API healthy · v<version>" with the scanner up — no warm-up text. The down-state is intentionally not captured (see the spec header comment). |
| `error-state.png` | `error-states.spec.ts` | full page | The API error surface after scanning a nonexistent root: the scanner's `404 not_found` JSON relayed through `/api/scan` and the inline "Findings unavailable / Graph unavailable" states. |

The repo-root `docs/screenshots/README.md` is owned by the orchestrator; this
file is the in-app manifest so the `apps/web` tree documents its own
screenshots.