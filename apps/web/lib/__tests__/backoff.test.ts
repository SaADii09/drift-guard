import { describe, expect, test } from "bun:test";
import {
  HEALTH_POLL_BASE_MS,
  HEALTH_POLL_CAP_MS,
  HEALTH_POLL_FACTOR,
  nextHealthDelay,
} from "../backoff";

describe("nextHealthDelay", () => {
  test("the first delay is the base interval", () => {
    expect(HEALTH_POLL_BASE_MS).toBe(4000);
    expect(nextHealthDelay(0)).toBe(4000);
  });

  test("doubles per consecutive failure", () => {
    expect(HEALTH_POLL_FACTOR).toBe(2);
    expect(nextHealthDelay(0)).toBe(4000);
    expect(nextHealthDelay(1)).toBe(8000);
    expect(nextHealthDelay(2)).toBe(16000);
    expect(nextHealthDelay(3)).toBe(32000);
  });

  test("caps at 60s and stays there", () => {
    expect(HEALTH_POLL_CAP_MS).toBe(60000);
    expect(nextHealthDelay(4)).toBe(60000); // 64000 -> clamped
    expect(nextHealthDelay(5)).toBe(60000);
    expect(nextHealthDelay(50)).toBe(60000);
    expect(nextHealthDelay(1_000_000)).toBe(60000);
  });

  test("is monotonically non-decreasing", () => {
    let previous = nextHealthDelay(0);
    for (let attempt = 1; attempt <= 40; attempt += 1) {
      const current = nextHealthDelay(attempt);
      expect(current).toBeGreaterThanOrEqual(previous);
      previous = current;
    }
  });

  test("truncates fractional attempts", () => {
    expect(nextHealthDelay(1.9)).toBe(nextHealthDelay(1));
    expect(nextHealthDelay(2.5)).toBe(nextHealthDelay(2));
  });

  test("defensive inputs fall back to the base interval", () => {
    expect(nextHealthDelay(-1)).toBe(4000);
    expect(nextHealthDelay(-100)).toBe(4000);
    expect(nextHealthDelay(Number.NaN)).toBe(4000);
    expect(nextHealthDelay(Number.POSITIVE_INFINITY)).toBe(4000);
  });

  test("never returns a non-positive value", () => {
    for (const attempt of [0, 1, 2, 7, 13, 40, 999]) {
      expect(nextHealthDelay(attempt)).toBeGreaterThan(0);
    }
  });
});