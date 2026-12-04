# Build Progress — DriftGuard (`PROGRESS.md`)

> **Status:** `in_progress` · **Current Step:** `2` · **JSON:** [`PROGRESS.json`](./PROGRESS.json)

| Step | Title | Status | Notes |
|---:|---|---|---|
| 0 | Environment & Toolchain Verification | `complete` | rustc/cargo 1.100.1, bun 1.4.5, git 2.56.1, python 3.13.1, pip 25.0.1. `docker`/`trivy`/`checkov` absent -> fallbacks: bundled fixtures, offline EPSS/OSV mocks, native/SQLite persistence. |
| 1 | Monorepo Scaffold & Env Templates | `complete` | 3 parallel fast-workers (isolated worktrees) + sequential merges + full gate green: scanner-rs (fmt/clippy/test), scorer-py (pytest 1 passed), apps/web (bun install/typecheck/build/lint exit 0, ESLint flat config in TypeScript). Root `.gitignore`, `.env.example`, README layout, `benchmarks`/`scripts`/`infra/aws-optional` placeholders. |
| 1 | Monorepo Scaffold & Env Templates | `pending` | |
| 2 | Rust HCL/Docker/IAM Parser & Blast-Radius Engine | `pending` | |
| 3 | SARIF 2.1.0 Exporter & Axum API | `pending` | |
| 4 | TerraGoat Benchmark Harness | `pending` | |
| 5 | Python FastAPI EPSS/OSV Scorer & Pytest | `pending` | |
| 6 | Next.js Attack-Path UI & Cold-Start Banner | `pending` | |
| 7 | Full Self-Test Suite & Playwright E2E | `pending` | |
| 8 | GitHub Actions CI & Acceptance Check | `pending` | |
| 9 | Free-First Deploy Manifests & Optional AWS IaC | `pending` | |
