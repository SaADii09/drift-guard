# DriftGuard CI — `.github/workflows/ci.yml`

Step 8 of `STEPS.md`. This file explains what the workflow runs, why it is
shaped the way it is, and how to reproduce every gate locally without a
GitHub runner.

## Triggers

| trigger | when |
| --- | --- |
| `push` (`main`) | any commit merged/pushed directly to `main` |
| `pull_request` (`main`) | any PR targeting `main` |
| `workflow_dispatch` | manual run from the Actions tab |

No scheduled/cron jobs: nothing in this repo needs a timezone-aware timer.

## Jobs

Five independent, parallel jobs on `ubuntu-latest` (one sequential chain would
have made the expensive Playwright job queue behind the cheap Rust/Python
gates, and would have let one component's failure hide behind another's log):

| job | what it runs |
| --- | --- |
| `rust` | stable toolchain, cargo cache, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (all `--manifest-path services/scanner-rs/Cargo.toml`) |
| `python` | Python 3.13 + pip cache, `pip install -e "services/scorer-py[dev]"`, `python -m pytest` from `services/scorer-py`, `cargo build --release`, `python benchmarks/bench_terragoat.py --skip-build`, then uploads `benchmarks/results.json` + `REPORT.md` |
| `web` | `oven-sh/setup-bun@v2` (Bun `1.4.x`), `bun install --frozen-lockfile`, `bun run typecheck`, `bun run lint`, `bun test`, `bun run build` — all in `apps/web` |
| `e2e` | checkout, Rust + cargo cache restore, scanner started on `:8190`, Bun, `bun install`, `bunx playwright install --with-shell chromium`, wait-for-port loops for `:8190` and `:3190`, `bunx playwright test --workers=1`, screenshot/report artifacts |
| `sarif-self-scan` | checkout, Rust + cargo cache restore, `cargo build --release`, `driftguard sarif benchmarks/fixtures/terragoat-equiv`, SARIF validated as 2.1.0 JSON, SARIF uploaded as an artifact and (best effort) to GitHub Code Scanning |

Workflow-level `permissions: contents: read`. Only `sarif-self-scan` widens
that to `security-events: write`, and only for its Code Scanning step.

### Why the benchmark is part of the python job

`benchmarks/bench_terragoat.py` exits **non-zero** unless finding recall is
1.0 with zero false negatives and zero false positives against
`benchmarks/baseline_expected.json`. That makes the "benchmark must exit 0"
acceptance rule a real gate: a scanner regression that loses findings fails CI
instead of quietly becoming a footnote in `benchmarks/REPORT.md`. `--skip-build`
is used because the job just built the release binary itself.

### Why the SARIF subcommand, not a `--sarif` flag

`services/scanner-rs/src/main.rs` defines `scan <PATH> [--json]` (JSON only) and a
separate `sarif <PATH>` subcommand that prints SARIF 2.1.0 to stdout. CI calls
the subcommand; the stdout is redirected into `driftguard-self-scan.sarif`,
validated (`$schema`, `version`, `runs[0].results`, per-result `ruleId`) and
then uploaded.

### Code Scanning upload semantics

`github/codeql-action/upload-sarif@v3` runs with `continue-on-error: true`.
The job already fails on its own if the scan exits non-zero or the SARIF fails
validation, so the upload is a convenience (findings surfacing in the Security
tab), never the gate. `continue-on-error` keeps a fork, a repo with Code
Scanning disabled, or a throttled ingest from turning an otherwise green run
red. The upload can be deleted with no loss of coverage.

## Reproduce CI locally

Repo root on Windows/PowerShell (or bash). Ports follow the isolated-port table
in `AGENTS.md`: scanner `8190`, scorer `8020`, web `3190`.

### Rust gate

```bash
cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml
cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path services/scanner-rs/Cargo.toml
```

### Python + benchmark gate

```bash
pip install -e "services/scorer-py[dev]"
cd services/scorer-py && python -m pytest && cd ../..
cargo build --release --manifest-path services/scanner-rs/Cargo.toml
python benchmarks/bench_terragoat.py --skip-build
```

### Web gate

```bash
cd apps/web
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun test
bun run build
```

`bun run build` succeeds with no scanner API running: `app/page.tsx` and every
`app/api/**` route handler are `export const dynamic = "force-dynamic"`, and all
scanner traffic happens from client components through those routes, so nothing
is fetched while Next collects page data.

### E2E gate

```bash
# terminal 1 — scanner API on 8190
cargo run --manifest-path services/scanner-rs/Cargo.toml --bin driftguard -- serve --port 8190

# terminal 2 — web dev server on 3190 (the dev script already pins -p 3190)
cd apps/web && bun run dev

# terminal 3 — specs
cd apps/web && bunx playwright test --workers=1
```

CI starts both servers itself (background steps + wait-for-port loops) instead
of relying on `playwright.config.ts`'s `webServer` array, so the workflow is not
coupled to that config's existence or to its ports.

### SARIF self-scan gate

```bash
cargo build --release --manifest-path services/scanner-rs/Cargo.toml
services/scanner-rs/target/release/driftguard sarif benchmarks/fixtures/terragoat-equiv \
  > driftguard-self-scan.sarif
```

(`services/scanner-rs/target/release/driftguard.exe` on Windows.)

### `scripts/verify.ts`

A one-command verification gate (`cargo test`, `pytest`, web build, Playwright
E2E, SARIF self-scan) is planned under `scripts/` and does **not** exist in the
tree yet. Until it lands, the explicit command lists above *are* the reference
for what CI runs; when it lands, `bun run scripts/verify.ts` will run the same
checks locally and CI will stay as the authoritative gate.

## Playwright cache: CI vs local

| | local (Windows) | CI (ubuntu-latest) |
| --- | --- | --- |
| browser cache | shared `%LOCALAPPDATA%\ms-playwright` (`chromium-1255` already cached) | per-run, empty; Chromium is downloaded each job |
| concurrency | **never** run Playwright concurrently with another repo on this machine | jobs may run in parallel; each runner has its own cache |
| E2E parallelism | serial (`--workers=1`) | serial (`--workers=1`) |

CI therefore calls `bunx playwright install --with-shell chromium` and lets it
download — that is expected, not a missed cache. The serial rule from
`AGENTS.md` is a local-machine protection against two repos fighting over one
shared browser cache; inside a single CI job the serial `--workers=1` remains
because the specs share one scanner API (`:8190`) and one web server (`:3190`.

## Caching

| cache | key | used by |
| --- | --- | --- |
| cargo target dir | `cargo-${{ runner.os }}-${{ hashFiles('services/scanner-rs/Cargo.lock') }}` (+ prefix restore-keys) | `rust` and `python` save, `e2e` and `sarif-self-scan` restore-only |
| pip | `hashFiles('services/scorer-py/pyproject.toml')` via `actions/setup-python@v5`'s `cache: pip` | `python` |
| Bun deps | not cached — `bun install --frozen-lockfile` is fast and correct against `bun.lock` | `web`, `e2e` |

`restore-only` jobs never write the cargo entry, so parallel jobs cannot fight
over the cache key. On a first run (or after a Cargo.lock change) every job is a
cache miss and builds from scratch; that costs build time, never correctness.

## Pinned action versions

| action | version |
| --- | --- |
| `actions/checkout` | `@v4` |
| `dtolnay/rust-toolchain` | `@stable` |
| `actions/setup-python` | `@v5` |
| `actions/cache` | `@v4` (and `actions/cache/restore@v4`) |
| `actions/upload-artifact` | `@v4` |
| `oven-sh/setup-bun` | `@v2` |
| `github/codeql-action/upload-sarif` | `@v3` |

Bun is pinned to the `1.4.x` range: `apps/web/package.json` has no
`packageManager` field, so `setup-bun` would otherwise fall back to `latest`,
and `bun-types` is `^1.4.5`.

## Scope

This workflow only ever reads the repository, runs tests, and uploads
artifacts. It never writes back to the repo, never deploys, and never touches
Playwright on the local machine — which is why it is also the gate that a
maintainer re-runs via **Actions → ci → Run workflow** (`workflow_dispatch`).