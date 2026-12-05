import { describe, expect, test } from "bun:test";
import {
  approxSecondsFromReference,
  formatBytes,
  formatMs,
  formatPercent,
} from "../format";

describe("formatBytes", () => {
  test("humanizes the benchmark peak RSS value", () => {
    // benchmarks/results.json: memory.peak_child_rss_bytes = 4993024
    expect(formatBytes(4993024)).toBe("4.76 MB");
    expect(formatBytes(4976640)).toBe("4.75 MB");
  });

  test("uses 1024-based units", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1)).toBe("1 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1048576)).toBe("1 MB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5 MB");
    expect(formatBytes(1073741824)).toBe("1 GB");
    expect(formatBytes(3 * 1024 ** 4)).toBe("3 TB");
  });

  test("trims trailing zeros without rounding away precision", () => {
    expect(formatBytes(100 * 1024)).toBe("100 KB");
    expect(formatBytes(1024 * 1024 + 1024 * 512)).toBe("1.5 MB");
    expect(formatBytes(1024 * 1024 - 1)).toBe("1024 KB"); // trailing zero trimmed
    expect(formatBytes(1024 * 1024 - 1024)).toBe("1023 KB");
  });

  test("handles negatives and non-finite input", () => {
    expect(formatBytes(-1024)).toBe("-1 KB");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("—");
  });
});

describe("formatMs", () => {
  test("renders the benchmark timing values", () => {
    // benchmarks/results.json timing_ms: median 13.134, min 12.607, max 14.176
    expect(formatMs(13.134)).toBe("13.13 ms");
    expect(formatMs(12.607)).toBe("12.61 ms");
    expect(formatMs(14.176)).toBe("14.18 ms");
  });

  test("keeps sub-second durations in milliseconds", () => {
    expect(formatMs(0)).toBe("0 ms");
    expect(formatMs(1)).toBe("1 ms");
    expect(formatMs(999.999)).toBe("1000 ms"); // rounds up, still ms
  });

  test("switches to seconds above 1s", () => {
    expect(formatMs(1000)).toBe("1 s");
    expect(formatMs(1234.5)).toBe("1.23 s");
    expect(formatMs(69577.123)).toBe("69.58 s");
    expect(formatMs(60000)).toBe("60 s");
  });

  test("handles non-finite input", () => {
    expect(formatMs(Number.NaN)).toBe("—");
  });
});

describe("formatPercent", () => {
  test("renders recall", () => {
    // benchmarks/results.json: recall.recall = 1.0
    expect(formatPercent(1)).toBe("100%");
    expect(formatPercent(1.0)).toBe("100%");
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(0.875)).toBe("87.5%");
    expect(formatPercent(0.5)).toBe("50%");
    expect(formatPercent(0.12345)).toBe("12.3%");
  });

  test("does not clamp out-of-range values", () => {
    expect(formatPercent(1.5)).toBe("150%");
    expect(formatPercent(-0.25)).toBe("-25%");
  });

  test("handles non-finite input", () => {
    expect(formatPercent(Number.NaN)).toBe("—");
  });
});

describe("approxSecondsFromReference", () => {
  test("parses the SPEC reference baseline strings", () => {
    expect(approxSecondsFromReference("<1s")).toBe(1);
    expect(approxSecondsFromReference("~5-6s")).toBe(6);
  });

  test("parses other common shapes", () => {
    expect(approxSecondsFromReference("2.5s")).toBe(2.5);
    expect(approxSecondsFromReference("0.8 s")).toBe(0.8);
    expect(approxSecondsFromReference("12s (cold)")).toBe(12);
  });

  test("returns null when no usable number is present", () => {
    expect(approxSecondsFromReference("")).toBeNull();
    expect(approxSecondsFromReference("not measured")).toBeNull();
    expect(approxSecondsFromReference("measured by this harness (see timing_ms)")).toBeNull();
  });

  test("uses the pessimistic bound of a range", () => {
    expect(approxSecondsFromReference("1-3s")).toBe(3);
    expect(approxSecondsFromReference("5-6s")).toBe(6);
  });
});