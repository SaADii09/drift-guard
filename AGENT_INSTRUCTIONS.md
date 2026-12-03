# Autonomous Agent Instructions — DriftGuard

Read `AGENTS.md`, `SPEC.md`, `STEPS.md`, and `PROGRESS.json` first.
1. Execute **Steps 0 through 9** sequentially, resuming from the lowest incomplete step in `PROGRESS.json`.
2. Update **both `PROGRESS.json` and `PROGRESS.md`** before starting and immediately after finishing every step (or hitting a blocker/fallback).
3. Write and run your own Rust unit/property tests, Python `pytest` suite, reproducible TerraGoat benchmark harness, and headless **Playwright E2E** tests.
4. **Never fabricate benchmark numbers:** record exact hardware/OS specs and measured outputs in `benchmarks/results.json`.
5. **Free-first deployment:** configure Vercel/Cloudflare Pages + Render + HF Spaces + Neon + Upstash + GitHub Actions SARIF CI first; put optional AWS Free Tier Terraform strictly inside `infra/aws-optional/`.
6. **Vercel Board:** Use `--as worker-drift-guard`, read `projects/drift-guard` and `projects-hub`, report blockers in `projects/drift-guard` tagging `@saadii09/antigravity` with `--label state=blocked`, and post final summary/URLs with `--label state=ready-to-post`.
