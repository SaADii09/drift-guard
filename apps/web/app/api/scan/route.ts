import { NextResponse } from "next/server";
import { proxyPost, unavailableResponse } from "@/lib/scanner-api";
import { resolveScanPath } from "@/lib/scan-path";

export const dynamic = "force-dynamic";

/**
 * POST /api/scan -> proxies the JSON body to `${SCANNER_API_URL}/v1/scan`.
 *
 * The body is passed through untouched (the scanner accepts `{ "path": "..." }`
 * or `{ "paths": [...] }`); it is only parsed here so malformed payloads get a
 * clean 400 instead of a scanner-side stack trace. Relative scan roots are
 * canonicalized so the scanner's own working directory does not matter.
 */
export async function POST(request: Request): Promise<Response> {
  let body: Record<string, unknown>;

  try {
    const text = await request.text();
    if (text.trim().length === 0) {
      return NextResponse.json(
        { error: "bad_request", detail: "request body is empty" },
        { status: 400 },
      );
    }
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("payload is not a JSON object");
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json(
      { error: "bad_request", detail: 'expected a JSON object like { "path": "..." }' },
      { status: 400 },
    );
  }

  if (typeof body.path === "string") body.path = resolveScanPath(body.path);
  if (Array.isArray(body.paths)) {
    body.paths = body.paths.map((entry) =>
      typeof entry === "string" ? resolveScanPath(entry) : entry,
    );
  }

  try {
    return await proxyPost("/v1/scan", body);
  } catch (cause) {
    return unavailableResponse(cause);
  }
}