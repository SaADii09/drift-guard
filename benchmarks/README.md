# DriftGuard Benchmarks

Placeholder for the **Step 4 — TerraGoat Benchmark Harness**.

Planned scope: reproducible scans over deliberately vulnerable Terraform
fixtures (Bridgecrew TerraGoat-equivalent) measuring DriftGuard Rust scan
latency (`ms`), peak memory (RSS), and finding recall.

Planned outputs:

- `benchmarks/results.json` — machine-readable metrics
- `benchmarks/REPORT.md` — human-readable report

Fixtures are **bundled** in `benchmarks/fixtures/` because `trivy` and
`checkov` are not installed locally; reference Checkov/Trivy baselines come
from documented published runs, never fabricated numbers.