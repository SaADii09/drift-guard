import { readFile } from "node:fs/promises";
import path from "node:path";
import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/**
 * The benchmark results file lives at the repo root (`benchmarks/results.json`)
 * while this app is served from `apps/web`, so the file is looked up relative to
 * the process working directory at REQUEST time (never at build time).
 */
const RELATIVE_CANDIDATES = [
  "../../benchmarks/results.json",
  "benchmarks/results.json",
] as const;

/** Resolve, de-duplicate and order every plausible location of the results file. */
function benchmarkCandidates(): string[] {
  const roots = [
    process.cwd(),
    path.resolve(process.cwd(), "..", ".."),
  ];
  const seen = new Set<string>();
  for (const root of roots) {
    for (const relative of RELATIVE_CANDIDATES) {
      seen.add(path.resolve(root, relative));
    }
  }
  return [...seen];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function readJsonObject(filePath: string): Promise<Record<string, unknown> | null> {
  try {
    const parsed: unknown = JSON.parse(await readFile(filePath, "utf8"));
    return isRecord(parsed) ? parsed : null;
  } catch {
    // Missing, unreadable or malformed file: let the caller try the next candidate.
    return null;
  }
}

/**
 * GET /api/benchmark -> the raw `benchmarks/results.json` contents.
 *
 * Read fresh on every request with `Cache-Control: no-store` so a regenerated
 * benchmark is picked up without redeploying the web app.
 */
export async function GET(): Promise<Response> {
  for (const candidate of benchmarkCandidates()) {
    const data = await readJsonObject(candidate);
    if (data) {
      return NextResponse.json(data, {
        headers: { "Cache-Control": "no-store" },
      });
    }
  }

  return NextResponse.json(
    {
      error: "benchmark_unavailable",
      detail:
        "benchmarks/results.json could not be read from any known location " +
        "(looked in: " +
        benchmarkCandidates().join(", ") +
        ")",
    },
    { status: 404, headers: { "Cache-Control": "no-store" } },
  );
}