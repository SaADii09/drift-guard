/**
 * Exponential backoff schedule for the cold-start health poller.
 *
 * The sequence is `base * factor ** attempt`, clamped to `cap`, and is a pure
 * function so the polling loop stays trivially testable.
 */

/** First retry delay: the banner polls every 4s while the API is healthy. */
export const HEALTH_POLL_BASE_MS = 4_000;

/** Multiplier applied per consecutive failure. */
export const HEALTH_POLL_FACTOR = 2;

/** Upper bound so a sleeping free-tier API is never polled too aggressively. */
export const HEALTH_POLL_CAP_MS = 60_000;

/**
 * Delay (ms) before the poll that follows `attempt` consecutive failures.
 *
 * `attempt` is 0-based: `nextHealthDelay(0) === 4000` (plain 4s cadence),
 * `nextHealthDelay(4) === 60000` (capped). Negative or non-finite attempts fall
 * back to the base delay.
 */
export function nextHealthDelay(attempt: number): number {
  if (!Number.isFinite(attempt) || attempt < 0) return HEALTH_POLL_BASE_MS;
  const steps = Math.floor(attempt);
  const raw = HEALTH_POLL_BASE_MS * HEALTH_POLL_FACTOR ** steps;
  if (!Number.isFinite(raw)) return HEALTH_POLL_CAP_MS;
  return Math.min(raw, HEALTH_POLL_CAP_MS);
}