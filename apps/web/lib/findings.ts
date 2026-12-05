/**
 * Pure, deterministic filtering and sorting for scanner findings.
 *
 * No DOM, no I/O — every function is total (never throws) and returns a new
 * array so callers can memoize results safely.
 */

import { SEVERITY_RANK, type Finding, type Severity } from "./types";

/** Sortable columns of the findings table. */
export type FindingSortKey =
  | "severity"
  | "rule"
  | "resource"
  | "file"
  | "message"
  | "remediation";

/** Sort direction. */
export type SortDirection = "asc" | "desc";

/**
 * Filter predicate for {@link filterFindings}. Every field is optional; an
 * absent or empty field matches everything (i.e. it is not a constraint).
 * String comparisons are case-insensitive substring matches.
 */
export interface FindingFilter {
  /** Only keep these severities. Empty/undefined keeps all severities. */
  severities?: readonly Severity[] | null;
  /** Case-insensitive substring match on the rule id (e.g. `dg0` matches `DG001`). */
  ruleId?: string | null;
  /** Case-insensitive substring match on the `file:line` location. */
  file?: string | null;
  /** Case-insensitive substring match across rule, severity, resource, file and message. */
  text?: string | null;
}

/** A filter that matches every finding. */
export const EMPTY_FILTER: FindingFilter = {};

/** Locale-independent string comparison (code-unit order) for determinism. */
function compareStrings(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Compares optional strings with `null`/`undefined` always sorting last. */
function compareOptionalStrings(
  a: string | null | undefined,
  b: string | null | undefined,
): number {
  const left = a ?? null;
  const right = b ?? null;
  if (left === right) return 0;
  if (left === null) return 1;
  if (right === null) return -1;
  return compareStrings(left, right);
}

/** The human-readable location of a finding, e.g. `main.tf:42`. */
export function locationLabel(finding: Finding): string {
  const file = finding.file ?? "—";
  const line = finding.line ?? null;
  return line === null ? file : `${file}:${line}`;
}

/** Lower-cased concatenation of every searchable field of a finding. */
function haystack(finding: Finding): string {
  return [
    finding.rule_id,
    finding.severity,
    finding.resource,
    finding.file ?? "",
    locationLabel(finding),
    finding.message,
    finding.remediation,
  ]
    .join("\n")
    .toLowerCase();
}

function normalizeSeverities(
  severities: readonly Severity[] | null | undefined,
): Set<Severity> | null {
  if (!severities || severities.length === 0) return null;
  return new Set(severities);
}

/**
 * Filters findings by severity, rule id, file and free text.
 *
 * Every comparison is case-insensitive. An empty filter is the identity
 * function (it returns the same findings in the same order).
 */
export function filterFindings(
  findings: readonly Finding[],
  filter: FindingFilter = EMPTY_FILTER,
): Finding[] {
  const severities = normalizeSeverities(filter.severities);
  const ruleId = (filter.ruleId ?? "").trim().toLowerCase();
  const file = (filter.file ?? "").trim().toLowerCase();
  const text = (filter.text ?? "").trim().toLowerCase();

  return findings.filter((finding) => {
    if (severities && !severities.has(finding.severity)) return false;
    if (ruleId && !finding.rule_id.toLowerCase().includes(ruleId)) return false;
    if (file && !locationLabel(finding).toLowerCase().includes(file)) return false;
    if (text && !haystack(finding).includes(text)) return false;
    return true;
  });
}

function compareByKey(
  a: Finding,
  b: Finding,
  key: FindingSortKey,
): number {
  switch (key) {
    case "severity": {
      const rank = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      return rank < 0 ? -1 : rank > 0 ? 1 : 0;
    }
    case "rule":
      return compareStrings(a.rule_id, b.rule_id);
    case "resource":
      return compareStrings(a.resource, b.resource);
    case "file":
      return compareStrings(locationLabel(a), locationLabel(b));
    case "message":
      return compareStrings(a.message, b.message);
    case "remediation":
      return compareStrings(a.remediation, b.remediation);
    default:
      return 0;
  }
}

/**
 * Total-order fallback used to break ties, so the sorted output is fully
 * deterministic (independent of `Array.prototype.sort` stability).
 */
function compareDefault(a: Finding, b: Finding): number {
  return (
    compareStrings(a.rule_id, b.rule_id) ||
    compareOptionalStrings(a.file, b.file) ||
    compareNumbers(a.line, b.line) ||
    compareStrings(a.resource, b.resource) ||
    compareStrings(a.message, b.message)
  );
}

/** Compares optional numbers with `null`/`undefined` always sorting last. */
function compareNumbers(
  a: number | null | undefined,
  b: number | null | undefined,
): number {
  const left = a ?? null;
  const right = b ?? null;
  if (left === right) return 0;
  if (left === null) return 1;
  if (right === null) return -1;
  return left < right ? -1 : left > right ? 1 : 0;
}

/**
 * Sorts findings by a column key, falling back to a stable total order so the
 * result never depends on the input order beyond the sort key itself.
 */
export function sortFindings(
  findings: readonly Finding[],
  key: FindingSortKey,
  direction: SortDirection = "asc",
): Finding[] {
  const sign = direction === "desc" ? -1 : 1;
  return [...findings].sort(
    (a, b) => sign * compareByKey(a, b, key) || compareDefault(a, b),
  );
}