# Sequential Build Steps — DriftGuard (`STEPS.md`)

Update `PROGRESS.json` and `PROGRESS.md` before and after every step.

- **Step 0 — Environment Check:** Verify `rustc`, `cargo`, `python`, `node`, `npm`, `git` (and optional `docker`, `trivy`, `checkov`). Apply Windows GNU/PATH fallbacks if needed.
- **Step 1 — Monorepo Scaffold:** Create `services/scanner-rs`, `services/scorer-py`, `apps/web`, `benchmarks`, `scripts`, `infra/aws-optional`, and `.env.example`.
- **Step 2 — Rust Parser & Blast-Radius Engine:** Implement HCL/Dockerfile/IAM parsers, rule catalog (`>=12` rules), graph shortest-path blast radius, and `>=12` unit/property tests (`cargo test`).
- **Step 3 — SARIF Exporter & Axum API:** Add SARIF 2.1.0 output + `/health`, `/v1/scan`, `/v1/sarif` endpoints + integration tests.
- **Step 4 — TerraGoat Benchmark Harness:** Run reproducible scans over vulnerable Terraform fixtures (clone TerraGoat or bundled equivalent fixture set if offline) measuring `ms` latency + recall; save `benchmarks/results.json` + `REPORT.md`.
- **Step 5 — Python FastAPI EPSS/OSV Scorer:** Implement `/health`, `/score/findings` (with deterministic offline mock fallback) + `pytest` suite.
- **Step 6 — Next.js Attack-Graph UI:** Build interactive graph, findings filter, benchmark comparison card, and free-tier cold-start banner; verify `npm run build`.
- **Step 7 — Full Self-Test & Playwright E2E:** Run `cargo test`, `pytest`, `npm run build`, and headless Playwright E2E (`npx playwright test`).
- **Step 8 — GitHub Actions CI:** Add `.github/workflows/ci.yml` running tests, E2E, and SARIF self-scan.
- **Step 9 — Free-First Deploy + Optional AWS:** Add `render.yaml`, HF Spaces `Dockerfile`, `apps/web/vercel.json`, and optional `infra/aws-optional/` Terraform last.
