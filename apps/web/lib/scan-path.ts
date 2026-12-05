/**
 * Scan-path resolution for the proxy routes.
 *
 * The scanner binary resolves relative scan roots against *its own* working
 * directory, which differs depending on how it was launched (`cargo run` from
 * the repo root, from `apps/web`, from a service directory, ...). The web app
 * therefore canonicalizes a user-supplied path to an absolute one before
 * proxying, trying the known repo layouts in order and falling back to the raw
 * string so the scanner can still emit its own 404 with its own message.
 *
 * Server-only helper: it touches the filesystem.
 */

import { existsSync } from "node:fs";
import path from "node:path";

/** The repo root as seen from `apps/web` (two levels up). */
export function repoRoot(): string {
  return path.resolve(process.cwd(), "..", "..");
}

/** Absolute candidate paths for a user-supplied scan root, best match first. */
export function scanPathCandidates(raw: string): string[] {
  if (path.isAbsolute(raw)) return [path.normalize(raw)];

  const candidates = [
    path.resolve(repoRoot(), raw),
    path.resolve(process.cwd(), raw),
    path.resolve(raw),
  ];

  const seen = new Set<string>();
  const unique: string[] = [];
  for (const candidate of candidates) {
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    unique.push(candidate);
  }
  return unique;
}

/**
 * Resolves `raw` to the first candidate that exists on disk.
 * When nothing exists, the raw string is returned untouched so that upstream
 * error handling (and its message) is fully owned by the scanner.
 */
export function resolveScanPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return raw;
  for (const candidate of scanPathCandidates(trimmed)) {
    if (existsSync(candidate)) return candidate;
  }
  return trimmed;
}