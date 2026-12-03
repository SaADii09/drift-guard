# DriftGuard — Technical Specification (`SPEC.md`)

## 1. Architecture
- **`services/scanner-rs` (Rust + `axum` + CLI binary `driftguard`):**
  - Parses Terraform `.tf` (`hcl-rs`), `Dockerfile`, and AWS IAM policy JSON.
  - Evaluates deterministic security & blast-radius rules (public S3/RDS, `0.0.0.0/0` SSH/RDP, wildcard IAM `*:*`, privileged Docker `USER root` / `ADD` secrets, unencrypted EBS/RDS) and builds an adjacency graph (`nodes`, `edges`, `shortest_blast_paths`).
  - Exports standard **SARIF 2.1.0** JSON for GitHub Code Scanning + REST API (`/health`, `/v1/scan`, `/v1/graph`, `/v1/sarif`).
- **`services/scorer-py` (Python FastAPI):**
  - Queries free **OSV.dev** + **FIRST EPSS** APIs (with deterministic offline fixture/mock fallback when offline/rate-limited) to enrich findings with exploit probability and composite risk scores (`0–100`).
- **`apps/web` (Next.js TypeScript):**
  - Interactive Attack-Path SVG/Graph Explorer, TerraGoat Benchmark comparison chart, SARIF Finding Inspector, and Free-Tier Cold-Start Warm-Up Banner (`/health` backoff).
- **Zero-CC Persistence & Fallbacks:** Uses Neon Postgres / Upstash Redis if env vars exist, otherwise runs cleanly with local SQLite / in-memory cache + offline fixture mode.

## 2. Benchmark & Acceptance Rules
- Include a reproducible TerraGoat benchmark script (`benchmarks/bench_terragoat.py` or `.ps1`) measuring DriftGuard Rust scan time (`ms`), peak memory, and finding recall against local/reference Checkov & Trivy baselines (`<1s` Trivy, `~5–6s` Checkov), outputting `benchmarks/results.json` and `benchmarks/REPORT.md`.
- Acceptance requires: `cargo test` 100% pass, valid SARIF 2.1.0 output, `pytest` 100% pass, `npm run build` + `lint` pass, headless Playwright E2E pass, `.github/workflows/ci.yml`, free-first deploy configs (`render.yaml`, HF `Dockerfile`, `vercel.json`), and optional `infra/aws-optional/`.
