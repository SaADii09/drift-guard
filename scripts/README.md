# DriftGuard Scripts

Helper scripts for the DriftGuard monorepo. Everything here is **Bun-run
TypeScript** (or Python for the benchmark harness) — no npm, no npx, no plain
`.js`/`.mjs` sources.

## `scripts/verify.ts` — full self-test gate

One command that runs the whole repository verification suite:

```bash
# from the repository root ONLY
bun run scripts/verify.ts
```

Output: a `STEP n — <gate>` banner per gate with inherited stdio (you see the
full `cargo`/`pytest`/`next` output live), a `PASS`/`FAIL` line with duration
per gate, and a final summary table. The first failing gate prints a `FAILED
at step n` banner plus the summary and exits with a non-zero status; a green
run prints `ALL GATES PASSED`.

Gates, in order:

| # | Gate | Command (as run) | cwd |
|---|------|------------------|-----|
| 1 | Install web deps | `bun install` | `apps/web` |
| 2 | Typecheck | `bun run typecheck` | `apps/web` |
| 3 | Lint | `bun run lint` | `apps/web` |
| 4 | Unit tests | `bun run test` (`bun test lib`) | `apps/web` |
| 5 | Production build | `bun run build` | `apps/web` |
| 6 | Rust format | `cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml` | repo root |
| 7 | Rust lints | `cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings` | repo root |
| 8 | Rust tests | `cargo test --manifest-path services/scanner-rs/Cargo.toml` | repo root |
| 9 | Python tests | `<.venv or python> -m pytest` | `services/scorer-py` |
| 10 | TerraGoat benchmark | `python benchmarks/bench_terragoat.py --skip-build` | repo root |

Notes:

- **Python resolution (gate 9):** the repo `.venv` is used when it exists
  (`.venv/Scripts/python.exe` on Windows, `.venv/bin/python` on POSIX);
  otherwise the ambient `python` on `PATH` is used.
- **Benchmark build (gate 10):** when
  `services/scanner-rs/target/release/driftguard(.exe)` exists from an earlier
  step, the harness runs with `--skip-build` (reusing the release binary). If
  the binary is absent, the same gate runs without the flag and the harness
  performs (and separately times) the release build itself.
- **Playwright E2E is deliberately not part of this script.** Per `AGENTS.md`
  the E2E run owns an exclusive serial slot (headless Chromium from the shared
  `%LOCALAPPDATA%\ms-playwright` cache, `@playwright/test` pinned to
  `1.65.2`, `fullyParallel: false`, `workers: 1`). Run it separately from
  `apps/web` with `bun run test:e2e`; the specs write their screenshots into
  the repo-root `docs/screenshots/` (manifest: `apps/web/e2e/SCREENSHOTS.md`).
- **Run from the repo root.** The script resolves the repo root from its own
  location, so every gate runs with a stable working directory regardless of
  where it was invoked from; the documented entry point is nevertheless
  `bun run scripts/verify.ts` from the repository root.
- Unit tests are scoped (`bun test lib`) because Bun's test runner also
  collects `*.spec.ts` files, which belong to the Playwright suite and must
  only run inside `playwright test`.

## Later steps

- Step 8 CI will call this script (plus a separate E2E job that owns the
  serial Playwright slot).
- `scripts/dev.*` (one-command local startup: scanner-rs on 8190, scorer-py
  on 8020, apps/web on 3190) remains a later-step addition.