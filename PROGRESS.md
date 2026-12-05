# Build Progress — DriftGuard (`PROGRESS.md`)

> **Status:** `in_progress` · **Current Step:** `7` · **JSON:** [`PROGRESS.json`](./PROGRESS.json)

| Step | Title | Status | Notes |
|---:|---|---|---|
| 0 | Environment & Toolchain Verification | `complete` | rustc/cargo 1.100.1, bun 1.4.5, git 2.56.1, python 3.13.1, pip 25.0.1. `docker`/`trivy`/`checkov` absent -> fallbacks: bundled fixtures, offline EPSS/OSV mocks, native/SQLite persistence. |
| 1 | Monorepo Scaffold & Env Templates | `complete` | 3 parallel fast-workers (isolated worktrees) + sequential merges + full gate green: scanner-rs (fmt/clippy/test), scorer-py (pytest 1 passed), apps/web (bun install/typecheck/build/lint exit 0, ESLint flat config in TypeScript). Root `.gitignore`, `.env.example`, README layout, `benchmarks`/`scripts`/`infra/aws-optional` placeholders. |
| 2 | Rust HCL/Docker/IAM Parser & Blast-Radius Engine | `complete` | 9 plan tasks, sequential worktree merges. Hand-rolled HCL subset parser (proptest no-panic), Dockerfile + IAM serde parsers, 18-rule DG catalog, hand-rolled graph with multi-predecessor BFS `shortest_blast_paths`, `driftguard scan <PATH> [--json]` CLI. FINAL GATE: fmt OK, clippy `--all-targets -D warnings` exit 0, 85 tests (82 unit + 3 integration E2E) pass. Coder model rotated mid-step (3 degenerate reports) — all merges orchestrator-verified. |
| 3 | SARIF 2.1.0 Exporter & Axum API | `complete` | 5/5 plan tasks: SARIF converter + `/health` + `POST /v1/scan` + `/v1/graph` + `/v1/sarif` + CORS + `serve` (8190) + `driftguard sarif` CLI. FINAL GATE: fmt/clippy `--all-targets -D warnings` clean, 113 tests, live server smoke verified. |
| 4 | TerraGoat Benchmark Harness | `complete` | Bundled equivalent fixtures (16 files, all 18 rules, 4 true-negatives); stdlib harness with Windows memory fallback. Measured: median scan ~13–14 ms, RSS ~5.0 MB, recall 1.0000 (19 TP, 0 FP/FN), deterministic. Trivy/Checkov figures labeled reference-not-measured. |
| 5 | Python FastAPI EPSS/OSV Scorer & Pytest | `complete` | OSV.dev + FIRST EPSS enrichment (live verified: Log4Shell EPSS 0.99999), deterministic offline fixture fallback, composite 0–100 scores, `POST /score/findings`. 79 pytest passed. |
| 6 | Next.js Attack-Path UI & Cold-Start Banner | `complete` | Proxy routes to the 8190 API (timeout+retry+503), SVG Attack-Path Explorer (deterministic layout), findings filter, benchmark card (reference-labeled), cold-start banner with backoff. 77 bun tests; build green with scanner down; live smoke verified. |
| 7 | Full Self-Test Suite & Playwright E2E | `pending` | |
| 8 | GitHub Actions CI & Acceptance Check | `pending` | |
| 9 | Free-First Deploy Manifests & Optional AWS IaC | `pending` | |