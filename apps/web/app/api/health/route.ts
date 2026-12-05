import { proxyGet, unavailableResponse } from "@/lib/scanner-api";

// The scanner API may be asleep (free-tier cold start) at any moment, so this
// route is always evaluated per request.
export const dynamic = "force-dynamic";

/**
 * GET /api/health -> proxies `${SCANNER_API_URL}/health`.
 *
 * Responds with the scanner's own body when it is up, and with a JSON 503
 * `{ error, detail }` when it is down — never an unhandled throw, so the
 * cold-start banner can always parse the response.
 */
export async function GET(): Promise<Response> {
  try {
    return await proxyGet("/health");
  } catch (cause) {
    return unavailableResponse(cause);
  }
}