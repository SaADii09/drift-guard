# DriftGuard — Rust IaC/Docker/IAM Blast-Radius Analyzer & EPSS Scorer

**Rust IaC / Docker / IAM Blast-Radius Graph Analyzer + Python EPSS/OSV Risk Scorer + Next.js Attack-Path UI**

## Repository Layout

| Path | What lives here |
|---|---|
| `services/scanner-rs` | Rust CLI + API (`driftguard`): HCL / Dockerfile / IAM parsing, blast-radius rules, attack graph, SARIF 2.1.0 export |
| `services/scorer-py` | Python FastAPI scorer: OSV.dev + FIRST EPSS enrichment with offline fixture fallback |
| `apps/web` | Next.js TypeScript UI (port **3190**): Attack-Path Graph Explorer, TerraGoat comparison, SARIF inspector |
| `benchmarks` | Step 4 TerraGoat benchmark harness (`results.json` + `REPORT.md`, bundled fixtures) |
| `scripts` | Helper scripts: verify, bench, dev startup |
| `infra/aws-optional` | Optional AWS deployment Terraform — delivered last in Step 9, never required |

DriftGuard parses Terraform (`.tf` HCL), `Dockerfile`, and AWS IAM JSON policies at native Rust speed, builds a resource-to-blast-radius attack graph, scores CVEs/misconfigurations with live **OSV.dev / NVD / EPSS** data (with deterministic offline mock fallback), outputs GitHub **SARIF** PR annotations, and visualizes attack paths in Next.js.

## Published Internet Benchmark Reference (Benchmark Target)
- **Testbed:** Bridgecrew **TerraGoat** deliberately vulnerable Terraform repository (plus synthetic multi-VPC/IAM graphs).
- **Published Baselines:**
  - **Trivy** (static Go scanner): typically completes local TerraGoat-scale scans in **< 1s** (~15–20% of Checkov's runtime).
  - **Checkov** (Python graph scanner): typically **~5–6s** with 750+ policies and deeper graph checks.
- **Chronos/DriftGuard Goal:** Measure and publish real DriftGuard Rust scan latency (ms), memory RSS, and rule recall side-by-side against Checkov/Trivy on TerraGoat (`benchmarks/results.json`) — never fabricate numbers.

## 100% Free Deployment Stack (Zero Credit Card)
- **CLI / GitHub Action:** Rust binary (`services/scanner-rs`)
- **Risk Scorer API:** Python FastAPI (`services/scorer-py`) on **Hugging Face Spaces** (Docker CPU) or **Render**
- **Frontend UI:** Next.js TypeScript (`apps/web`) on **Vercel Hobby** or **Cloudflare Pages**
- **Persistence / Cache:** **Neon** Postgres + **Upstash** Redis (with local SQLite/in-memory fallbacks)
- **Optional AWS Last:** `infra/aws-optional/` Terraform only

Start with [`AGENT_INSTRUCTIONS.md`](./AGENT_INSTRUCTIONS.md) and [`PROGRESS.json`](./PROGRESS.json).
