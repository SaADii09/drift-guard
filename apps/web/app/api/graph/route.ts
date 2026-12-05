import { NextResponse } from "next/server";
import { proxyGet, unavailableResponse } from "@/lib/scanner-api";
import { resolveScanPath } from "@/lib/scan-path";

export const dynamic = "force-dynamic";

/**
 * GET /api/graph?path=<scan root> -> proxies `/v1/graph`.
 *
 * Returns the scanner's `GraphData` (nodes, edges, shortest_blast_paths).
 */
export async function GET(request: Request): Promise<Response> {
  const raw = new URL(request.url).searchParams.get("path");
  if (!raw) {
    return NextResponse.json(
      { error: "bad_request", detail: "query parameter 'path' is required" },
      { status: 400 },
    );
  }

  // Canonicalize so the scan root does not depend on the scanner's own cwd.
  const scanPath = resolveScanPath(raw);

  try {
    return await proxyGet(`/v1/graph?path=${encodeURIComponent(scanPath)}`);
  } catch (cause) {
    return unavailableResponse(cause);
  }
}