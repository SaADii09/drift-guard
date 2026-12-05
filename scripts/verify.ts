#!/usr/bin/env bun
/**
 * DriftGuard — full self-test entry point (Step 7).
 *
 * MUST be run from the repository root with Bun:
 *
 *   bun run scripts/verify.ts
 *
 * Every gate runs in the order below with inherited stdio; the first failure
 * prints a `FAIL` banner plus a summary of the gates that already ran and
 * exits with a non-zero status. A fully green run prints the final summary
 * table and `ALL GATES PASSED`.
 *
 * Gates:
 *   1.  `bun install`                       in apps/web
 *   2.  `bun run typecheck`                 in apps/web
 *   3.  `bun run lint`                      in apps/web
 *   4.  `bun run test`                      in apps/web (unit suites; scoped
 *                                            to `lib` so the Playwright
 *                                            `*.spec.ts` files are not
 *                                            collected by the Bun test runner)
 *   5.  `bun run build`                     in apps/web
 *   6.  `cargo fmt --check`                 services/scanner-rs
 *   7.  `cargo clippy --all-targets -- -D warnings`
 *   8.  `cargo test`                        services/scanner-rs
 *   9.  `python -m pytest`                  services/scorer-py (uses the
 *                                            repo `.venv` python when one
 *                                            exists, else `python`)
 *  10.  `python benchmarks/bench_terragoat.py --skip-build`
 *                                            (falls back to a full benchmark
 *                                            build when the release binary is
 *                                            absent)
 *
 * The Playwright E2E suite is intentionally NOT part of this script: per
 * AGENTS.md it owns an exclusive serial slot and is run separately with
 * `bun run test:e2e` inside `apps/web` (headless Chromium from the shared
 * `%LOCALAPPDATA%\ms-playwright` cache, `@playwright/test` pinned to 1.65.2).
 */

import { existsSync } from "node:fs";
import path from "node:path";

/** Repository root — stable regardless of the process cwd. */
const ROOT = path.resolve(import.meta.dir, "..");

/** apps/web — every JS-ecosystem gate runs from here. */
const WEB_DIR = path.join(ROOT, "apps/web");

/** services/scorer-py — the Python gate cwd. */
const SCORER_DIR = path.join(ROOT, "services", "scorer-py");

interface Gate {
  /** Short label used in banners and the summary table. */
  readonly label: string;
  /** Full command line (also echoed before the gate runs). */
  readonly command: string;
  /** Command tokens for `Bun.spawnSync`. */
  readonly cmd: readonly string[];
  /** Working directory. */
  readonly cwd: string;
}

interface GateResult {
  readonly index: number;
  readonly label: string;
  readonly command: string;
  readonly durationMs: number;
  readonly status: "PASS" | "FAIL";
}

const BORDER = "=".repeat(78);

function printBanner(text: string): void {
  console.log(`\n${BORDER}\n${text}\n${BORDER}`);
}

/** Relative display path so the echoed commands stay copy-pasteable. */
function relative(cwd: string): string {
  const rel = path.relative(ROOT, cwd);
  return rel.length === 0 ? "." : rel;
}

/**
 * Resolved Python interpreter: the repo `.venv` when one exists (Windows
 * layout first, POSIX fallback), otherwise the ambient `python`.
 */
function resolvePython(): string {
  const candidates =
    process.platform === "win32"
      ? [
          path.join(ROOT, ".venv", "Scripts", "python.exe"),
          path.join(ROOT, ".venv", "bin", "python"),
        ]
      : [
          path.join(ROOT, ".venv", "bin", "python"),
          path.join(ROOT, ".venv", "Scripts", "python.exe"),
        ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return "python";
}

/** Release scanner binary path for this platform. */
function releaseBinary(): string {
  const name =
    process.platform === "win32" ? "driftguard.exe" : "driftguard";
  return path.join(ROOT, "services", "scanner-rs", "target", "release", name);
}

/** Builds the gate list (evaluated lazily so file checks stay fresh). */
function gates(): Gate[] {
  const python = resolvePython();
  // A release binary from an earlier step lets the benchmark skip the timed
  // release build; without one, the harness builds it itself.
  const benchCommand: string[] = [python, "benchmarks/bench_terragoat.py"];
  if (existsSync(releaseBinary())) {
    benchCommand.push("--skip-build");
  }

  return [
    {
      label: "bun install (apps/web)",
      command: "bun install",
      cmd: ["bun", "install"],
      cwd: WEB_DIR,
    },
    {
      label: "typecheck (tsc --noEmit)",
      command: "bun run typecheck",
      cmd: ["bun", "run", "typecheck"],
      cwd: WEB_DIR,
    },
    {
      label: "lint (eslint --max-warnings 0)",
      command: "bun run lint",
      cmd: ["bun", "run", "lint"],
      cwd: WEB_DIR,
    },
    {
      label: "unit tests (bun test lib)",
      command: "bun run test",
      cmd: ["bun", "run", "test"],
      cwd: WEB_DIR,
    },
    {
      label: "production build (next build)",
      command: "bun run build",
      cmd: ["bun", "run", "build"],
      cwd: WEB_DIR,
    },
    {
      label: "cargo fmt --check",
      command: "cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml",
      cmd: [
        "cargo",
        "fmt",
        "--check",
        "--manifest-path",
        "services/scanner-rs/Cargo.toml",
      ],
      cwd: ROOT,
    },
    {
      label: "cargo clippy (all targets, -D warnings)",
      command:
        "cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings",
      cmd: [
        "cargo",
        "clippy",
        "--manifest-path",
        "services/scanner-rs/Cargo.toml",
        "--all-targets",
        "--",
        "-D",
        "warnings",
      ],
      cwd: ROOT,
    },
    {
      label: "cargo test",
      command: "cargo test --manifest-path services/scanner-rs/Cargo.toml",
      cmd: ["cargo", "test", "--manifest-path", "services/scanner-rs/Cargo.toml"],
      cwd: ROOT,
    },
    {
      label: "pytest (services/scorer-py)",
      command: `${python} -m pytest`,
      cmd: [python, "-m", "pytest"],
      cwd: SCORER_DIR,
    },
    {
      label: "TerraGoat benchmark harness",
      command: benchCommand.join(" "),
      cmd: benchCommand,
      cwd: ROOT,
    },
  ];
}

/** Runs one gate with inherited stdio; returns PASS/FAIL. */
function runGate(index: number, gate: Gate): GateResult {
  printBanner(
    `STEP ${index} — ${gate.label}\n$ ${gate.command}    (cwd: ${relative(gate.cwd)})`,
  );

  const started = performance.now();
  let exitCode: number | null;
  try {
    const proc = Bun.spawnSync({
      cmd: [...gate.cmd],
      cwd: gate.cwd,
      stdin: "inherit",
      stdout: "inherit",
      stderr: "inherit",
      env: process.env,
    });
    exitCode = proc.exitCode;
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    console.error(`verify: could not start command: ${detail}`);
    exitCode = null;
  }
  const durationMs = performance.now() - started;

  const status: "PASS" | "FAIL" =
    exitCode === 0 ? "PASS" : "FAIL";

  console.log(
    `${status} (${(durationMs / 1000).toFixed(1)}s, exit ${
      exitCode === null ? "spawn-error" : exitCode
    }) — ${gate.command}`,
  );

  return {
    index,
    label: gate.label,
    command: gate.command,
    durationMs,
    status,
  };
}

/** Final summary table over every recorded gate. */
function printSummary(results: readonly GateResult[]): void {
  printBanner("SUMMARY");
  const header = ["#", "gate", "command", "time", "status"];
  const rows = results.map((result) => [
    String(result.index),
    result.label,
    result.command,
    `${(result.durationMs / 1000).toFixed(1)}s`,
    result.status,
  ]);
  const widths = header.map((text, column) =>
    Math.max(text.length, ...rows.map((row) => row[column]?.length ?? 0)),
  );
  const line = (cells: readonly string[]): string =>
    cells
      .map((cell, column) => cell.padEnd(widths[column] ?? 0))
      .join("  |  ");
  console.log(line(header));
  console.log(widths.map((width) => "-".repeat(width)).join("  |  "));
  for (const row of rows) console.log(line(row));
}

function main(): void {
  if (process.cwd() !== ROOT) {
    console.log(
      `verify: running from ${process.cwd()} — repo root resolved to ${ROOT}.`,
    );
    console.log(
      "verify: intended usage is `bun run scripts/verify.ts` from the repo root.",
    );
  }

  printBanner(
    "DriftGuard — full self-test (bun + cargo + python)\n" +
      "repo root: " +
      ROOT +
      "\nNOTE: the Playwright E2E suite is NOT run here (exclusive serial slot; " +
      "run `bun run test:e2e` in apps/web separately).",
  );

  const results: GateResult[] = [];
  const planned = gates();

  planned.forEach((gate, position) => {
    const index = position + 1;
    const result = runGate(index, gate);
    results.push(result);
    if (result.status === "FAIL") {
      printBanner(`FAILED at step ${index} — ${gate.label}`);
      printSummary(results);
      console.error(`\nverify: stopping at step ${index}; exit code 1.`);
      process.exit(1);
    }
  });

  printSummary(results);
  printBanner(`ALL GATES PASSED (${results.length}/${results.length})`);
  console.log(
    "Remaining (not part of this gate): `bun run test:e2e` in apps/web — " +
      "headless Chromium E2E over the shared webServer.",
  );
}

main();