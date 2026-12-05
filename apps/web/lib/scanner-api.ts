/**
 * Server-side proxy helpers for the DriftGuard scanner API.
 *
 * Every Next.js route handler under `app/api/**` funnels through here so that:
 * - the browser only ever talks to the web app on :3190 (no CORS, no exposed
 *   upstream host),
 * - upstream failures (scanner asleep on a free tier, wrong port, slow start)
 *   always degrade into a JSON `503` instead of an unhandled throw,
 * - a single retry with a short backoff covers cold-start races.
 *
 * These helpers are only ever used from route handlers (server side) — never
 * import them into a client component.
 */

import { NextResponse } from "next/server";

/** Fallback when `SCANNER_API_URL` is unset: the local scanner API port. */
export const DEFAULT_SCANNER_API_URL = "http://127.0.0.1:8190";

/** Per-attempt upstream timeout. */
export const UPSTREAM_TIMEOUT_MS = 10_000;

/** Backoff between the first and the single retry. */
export const UPSTREAM_RETRY_BACKOFF_MS = 500;

/** Total attempts per proxied request (first try + one retry). */
export const UPSTREAM_ATTEMPTS = 2;

/** Resolved scanner base URL, with any trailing slashes stripped. */
export function scannerBaseUrl(): string {
  const raw = process.env.SCANNER_API_URL;
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  const base = trimmed.length > 0 ? trimmed : DEFAULT_SCANNER_API_URL;
  return base.replace(/\/+$/, "");
}

/** Absolute upstream URL for a scanner-relative path such as `/health`. */
export function scannerUrl(path: string): string {
  const suffix = path.startsWith("/") ? path : `/${path}`;
  return `${scannerBaseUrl()}${suffix}`;
}

/** Promise-based sleep used for the retry backoff. */
export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * `fetch` with an `AbortController` deadline.
 *
 * The timer is always cleared, so a resolved response never leaves a dangling
 * timeout behind; a hung upstream rejects once `ms` elapses.
 */
export async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  ms: number = UPSTREAM_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Re-emits an upstream response verbatim (status + headers + body).
 *
 * The body is buffered as text so stale `content-length` / `content-encoding`
 * headers from the upstream can be dropped safely.
 */
async function relayUpstream(upstream: Response): Promise<Response> {
  const body = await upstream.text();
  const headers = new Headers(upstream.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.delete("transfer-encoding");
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json; charset=utf-8");
  }
  return new Response(body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

/** The canonical JSON error shape for an unreachable scanner. */
export function scannerUnavailable(error: string, detail: string): NextResponse {
  return NextResponse.json({ error, detail }, { status: 503 });
}

/** Builds a `503` response from an unknown thrown value. */
export function unavailableResponse(cause: unknown): NextResponse {
  const detail =
    cause instanceof Error ? cause.message : String(cause ?? "unknown error");
  return scannerUnavailable("scanner_unavailable", detail);
}

/**
 * Fetches `url` with one retry on transport errors and 5xx upstream responses.
 * Returns the first acceptable response; throws the last transport error when
 * every attempt failed.
 */
async function fetchWithRetry(url: string, init: RequestInit): Promise<Response> {
  let lastError: unknown = new Error("upstream request never attempted");

  for (let attempt = 1; attempt <= UPSTREAM_ATTEMPTS; attempt += 1) {
    try {
      const response = await fetchWithTimeout(url, init, UPSTREAM_TIMEOUT_MS);
      if (response.ok || response.status < 500) return response;
      lastError = new Error(
        `upstream ${url} responded with status ${response.status}`,
      );
    } catch (cause) {
      lastError = cause;
    }
    if (attempt < UPSTREAM_ATTEMPTS) await sleep(UPSTREAM_RETRY_BACKOFF_MS);
  }

  throw lastError;
}

/** True when `path` is a scanner-relative API path (defensive input check). */
function assertUpstreamPath(path: string): void {
  if (typeof path !== "string" || path.length === 0) {
    throw new Error("upstream path must be a non-empty string");
  }
  if (!path.startsWith("/")) {
    throw new Error(`upstream path must start with "/": ${path}`);
  }
}

/**
 * Proxies a GET to the scanner, e.g. `proxyGet("/v1/graph?path=...")`.
 * Any failure becomes a `503` JSON body rather than a thrown error.
 */
export async function proxyGet(upstreamPath: string): Promise<Response> {
  try {
    assertUpstreamPath(upstreamPath);
    return await relayUpstream(
      await fetchWithRetry(scannerUrl(upstreamPath), { method: "GET" }),
    );
  } catch (cause) {
    return unavailableResponse(cause);
  }
}

/**
 * Proxies a JSON POST to the scanner, e.g. `proxyPost("/v1/scan", { path })`.
 * Any failure becomes a `503` JSON body rather than a thrown error.
 */
export async function proxyPost(
  upstreamPath: string,
  body: unknown,
): Promise<Response> {
  try {
    assertUpstreamPath(upstreamPath);
    const init: RequestInit = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body ?? {}),
    };
    return await relayUpstream(await fetchWithRetry(scannerUrl(upstreamPath), init));
  } catch (cause) {
    return unavailableResponse(cause);
  }
}