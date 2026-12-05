/**
 * Unit tests for `lib/scanner-api.ts`.
 *
 * Every network call in this module goes through the global `fetch`, so the
 * tests monkeypatch `globalThis.fetch` to drive the three states the proxy has
 * to survive: a healthy scanner, a hung scanner (the abort path) and a scanner
 * that is simply not there (the retry + 503 path). No real sockets are opened.
 */

import { afterEach, describe, expect, test } from "bun:test";
import {
  DEFAULT_SCANNER_API_URL,
  UPSTREAM_ATTEMPTS,
  UPSTREAM_RETRY_BACKOFF_MS,
  UPSTREAM_TIMEOUT_MS,
  fetchWithTimeout,
  proxyGet,
  proxyPost,
  scannerBaseUrl,
  scannerUnavailable,
  scannerUrl,
  unavailableResponse,
} from "../scanner-api";

/** The shape of a fetch implementation as far as this module is concerned. */
type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

const originalFetch = globalThis.fetch;

/** Replaces the global fetch with `mock` (restored in `afterEach`). */
function withFetch(mock: FetchLike): void {
  globalThis.fetch = mock as unknown as typeof globalThis.fetch;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const HEALTH_PAYLOAD = {
  status: "ok",
  service: "driftguard-scanner",
  version: "0.1.0",
};

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("scanner URLs", () => {
  test("defaults to the local scanner API port", () => {
    const previous = process.env.SCANNER_API_URL;
    try {
      delete process.env.SCANNER_API_URL;
      expect(DEFAULT_SCANNER_API_URL).toBe("http://127.0.0.1:8190");
      expect(UPSTREAM_TIMEOUT_MS).toBe(10_000);
      expect(UPSTREAM_RETRY_BACKOFF_MS).toBe(500);
      expect(UPSTREAM_ATTEMPTS).toBe(2);
      expect(scannerBaseUrl()).toBe("http://127.0.0.1:8190");
      expect(scannerUrl("/health")).toBe("http://127.0.0.1:8190/health");
    } finally {
      if (previous === undefined) delete process.env.SCANNER_API_URL;
      else process.env.SCANNER_API_URL = previous;
    }
  });

  test("SCANNER_API_URL overrides the default and trailing slashes are stripped", () => {
    const previous = process.env.SCANNER_API_URL;
    try {
      process.env.SCANNER_API_URL = "http://scanner.internal:9000///";
      expect(scannerBaseUrl()).toBe("http://scanner.internal:9000");
      expect(scannerUrl("/v1/graph")).toBe("http://scanner.internal:9000/v1/graph");

      // A blank override is treated as "unset".
      process.env.SCANNER_API_URL = "   ";
      expect(scannerBaseUrl()).toBe(DEFAULT_SCANNER_API_URL);

      // Paths without a leading slash get one.
      expect(scannerUrl("health")).toBe("http://127.0.0.1:8190/health");
    } finally {
      if (previous === undefined) delete process.env.SCANNER_API_URL;
      else process.env.SCANNER_API_URL = previous;
    }
  });
});

describe("fetchWithTimeout", () => {
  test("resolves normally when the upstream answers in time", async () => {
    withFetch(() => Promise.resolve(jsonResponse(HEALTH_PAYLOAD)));
    const response = await fetchWithTimeout("http://127.0.0.1:8190/health");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(HEALTH_PAYLOAD);
  });

  test("aborts a never-resolving upstream instead of hanging forever", async () => {
    let signal: AbortSignal | undefined;
    withFetch(
      (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          signal = init?.signal ?? undefined;
          init?.signal?.addEventListener(
            "abort",
            () => reject(new Error("The operation was aborted.")),
            { once: true },
          );
        }),
    );

    const started = Date.now();
    await expect(
      fetchWithTimeout("http://127.0.0.1:8190/hangs", {}, 25),
    ).rejects.toThrow(/aborted/i);
    expect(signal?.aborted).toBe(true);
    // The deadline must not be the full default 10s, and must not hang at all.
    expect(Date.now() - started).toBeLessThan(UPSTREAM_TIMEOUT_MS / 2);
  });

  test("propagates a transport rejection untouched", async () => {
    withFetch(() => Promise.reject(new Error("connect ECONNREFUSED")));
    await expect(
      fetchWithTimeout("http://127.0.0.1:8190/health", {}, 25),
    ).rejects.toThrow("connect ECONNREFUSED");
  });
});

describe("the 503 error shape", () => {
  test("unavailableResponse maps any thrown value onto {error, detail}", async () => {
    const causes: unknown[] = [
      new Error("connect ECONNREFUSED 127.0.0.1:8190"),
      "boom",
      null,
      undefined,
      { weird: true },
    ];

    for (const cause of causes) {
      const response = unavailableResponse(cause);
      expect(response.status).toBe(503);
      const body = (await response.json()) as Record<string, unknown>;
      expect(typeof body.error).toBe("string");
      expect(body.error).toBe("scanner_unavailable");
      expect(typeof body.detail).toBe("string");
      expect((body.detail as string).length).toBeGreaterThan(0);
    }
  });

  test("scannerUnavailable builds the canonical shape", async () => {
    const response = scannerUnavailable("scanner_unavailable", "nope");
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({
      error: "scanner_unavailable",
      detail: "nope",
    });
  });
});

describe("proxyGet", () => {
  test("relays a healthy upstream verbatim without retrying", async () => {
    let calls = 0;
    withFetch(() => {
      calls += 1;
      return Promise.resolve(jsonResponse(HEALTH_PAYLOAD));
    });

    const response = await proxyGet("/health");
    expect(calls).toBe(1);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(await response.json()).toEqual(HEALTH_PAYLOAD);
  });

  test("retries exactly once on a transport error, then returns a 503", async () => {
    let calls = 0;
    withFetch(() => {
      calls += 1;
      return Promise.reject(new Error("connect ECONNREFUSED 127.0.0.1:8190"));
    });

    const started = Date.now();
    const response = await proxyGet("/health");
    const elapsed = Date.now() - started;

    expect(calls).toBe(UPSTREAM_ATTEMPTS);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({
      error: "scanner_unavailable",
      detail: "connect ECONNREFUSED 127.0.0.1:8190",
    });
    // The retry must be spaced by the documented backoff, not fire instantly.
    expect(elapsed).toBeGreaterThanOrEqual(UPSTREAM_RETRY_BACKOFF_MS - 50);
  }, 15_000);

  test("every attempt carries its own abort signal", async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    withFetch((_input, init) => {
      signals.push(init?.signal);
      return Promise.reject(new Error("connect ECONNREFUSED"));
    });

    const response = await proxyGet("/health");
    expect(response.status).toBe(503);
    expect(signals).toHaveLength(UPSTREAM_ATTEMPTS);
    for (const signal of signals) {
      expect(signal).toBeInstanceOf(AbortSignal);
    }
  }, 15_000);

  test("a 5xx upstream is retried and the failure surfaces as a 503", async () => {
    let calls = 0;
    withFetch(() => {
      calls += 1;
      return Promise.resolve(
        jsonResponse({ error: "internal", detail: "scanner crashed" }, 500),
      );
    });

    const response = await proxyGet("/v1/graph?path=benchmarks");
    expect(calls).toBe(UPSTREAM_ATTEMPTS);
    expect(response.status).toBe(503);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.error).toBe("scanner_unavailable");
    expect(String(body.detail)).toContain("500");
  }, 15_000);

  test("a 4xx upstream is relayed as-is with no retry", async () => {
    let calls = 0;
    withFetch(() => {
      calls += 1;
      return Promise.resolve(
        jsonResponse({ error: "not_found", detail: "no such path" }, 404),
      );
    });

    const response = await proxyGet("/v1/sarif?path=/nope");
    expect(calls).toBe(1);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({
      error: "not_found",
      detail: "no such path",
    });
  });

  test("rejects upstream paths that are not rooted", async () => {
    withFetch(() => {
      throw new Error("fetch must not be called for an invalid upstream path");
    });
    const response = await proxyGet("health");
    expect(response.status).toBe(503);
    const body = (await response.json()) as Record<string, unknown>;
    expect(String(body.detail)).toContain('upstream path must start with "/"');
  });
});

describe("proxyPost", () => {
  test("forwards the JSON body and content type verbatim", async () => {
    const seen: { url: string; method: string; body: string; type: string | null }[] = [];
    withFetch((input, init) => {
      seen.push({
        url: String(input),
        method: String(init?.method ?? ""),
        body: String(init?.body ?? ""),
        type: new Headers(init?.headers).get("content-type"),
      });
      return Promise.resolve(
        jsonResponse({
          findings: [],
          graph: { nodes: [], edges: [], shortest_blast_paths: [] },
        }),
      );
    });

    const response = await proxyPost("/v1/scan", {
      path: "benchmarks/fixtures/terragoat-equiv",
    });

    expect(response.status).toBe(200);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.method).toBe("POST");
    expect(seen[0]?.url).toContain("/v1/scan");
    expect(seen[0]?.type).toBe("application/json");
    expect(JSON.parse(seen[0]?.body ?? "null")).toEqual({
      path: "benchmarks/fixtures/terragoat-equiv",
    });
    expect(await response.json()).toEqual({
      findings: [],
      graph: { nodes: [], edges: [], shortest_blast_paths: [] },
    });
  });

  test("returns a 503 when the scanner is down", async () => {
    let calls = 0;
    withFetch(() => {
      calls += 1;
      return Promise.reject(new Error("connect ECONNREFUSED"));
    });

    const response = await proxyPost("/v1/scan", { path: "x" });
    expect(calls).toBe(UPSTREAM_ATTEMPTS);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({
      error: "scanner_unavailable",
      detail: "connect ECONNREFUSED",
    });
  }, 15_000);
});