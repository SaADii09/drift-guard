/**
 * Pure display formatters for the benchmark card (bytes, milliseconds,
 * percentages) plus a strictly-labelled parser for the *reference, not
 * measured* baseline strings in `benchmarks/results.json`.
 *
 * All formatters are locale-independent (always `.` as the decimal separator)
 * so rendered output is deterministic across machines.
 */

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB", "PB"] as const;

/** Trims trailing zeros (and a dangling dot) without ever using `toFixed`. */
function trimZeros(value: string): string {
  if (!value.includes(".")) return value;
  return value.replace(/0+$/, "").replace(/\.$/, "");
}

/** Renders a number with at most `decimals` fractional digits, trimmed. */
function fixed(value: number, decimals: number): string {
  return trimZeros(value.toFixed(decimals));
}

/**
 * Humanizes a byte count using 1024-based units, e.g. `4993024 -> "4.76 MB"`.
 * Negative values keep their sign; non-finite input renders as `"—"`.
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes)) return "—";
  const sign = bytes < 0 ? "-" : "";
  let value = Math.abs(bytes);
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const rendered = unit === 0 ? fixed(value, 0) : fixed(value, 2);
  return `${sign}${rendered} ${BYTE_UNITS[unit]}`;
}

/**
 * Formats a duration: sub-second values stay in milliseconds
 * (`13.134 -> "13.13 ms"`), larger values switch to seconds.
 */
export function formatMs(ms: number): string {
  if (!Number.isFinite(ms)) return "—";
  if (Math.abs(ms) < 1000) return `${fixed(ms, 2)} ms`;
  return `${fixed(ms / 1000, 2)} s`;
}

/**
 * Formats a 0–1 fraction as a percentage, e.g. `1 -> "100%"`, `0.875 -> "87.5%"`.
 * Values above 1 are still rendered (never clamped) so the raw data stays visible.
 */
export function formatPercent(fraction: number): string {
  if (!Number.isFinite(fraction)) return "—";
  return `${fixed(fraction * 100, 1)}%`;
}

/**
 * Extracts an approximate duration in **seconds** from a reference baseline
 * string such as `"<1s"` or `"~5-6s"`.
 *
 * This exists only to draw the comparison bar for tools that were *not*
 * measured in this run: the raw string is always what gets displayed, and the
 * caller must label the bar as an approximation. Ranges resolve to their upper
 * bound (the pessimistic reading). Returns `null` when no number is present.
 */
export function approxSecondsFromReference(value: string): number | null {
  const numbers = value.match(/-?\d+(?:\.\d+)?/g);
  if (!numbers || numbers.length === 0) return null;
  const parsed = numbers
    .map((token) => Number(token))
    .filter((n) => Number.isFinite(n));
  if (parsed.length === 0) return null;
  const seconds = Math.max(...parsed.map((n) => Math.abs(n)));
  return seconds > 0 ? seconds : null;
}