import { NextResponse } from "next/server";
import { proxyGet, unavailableResponse } from "@/lib/scanner-api";
import { resolveScanPath } from "@/lib/scan-path";

export const dynamic = "force-dynamic";

/**
 * GET /api/sarif?path=<scan root> -> proxies `/v1/sarif`.
 *
 * Returns SARIF 2.1.0 JSON as produced by the Rust scanner.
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
    return await proxyGet(`/v1/sarif?path=${encodeURIComponent(scanPath)}`);
  } catch (cause) {
    return unavailableResponse(cause);
  }
}