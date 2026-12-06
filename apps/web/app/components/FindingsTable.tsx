"use client";

/**
 * SARIF-compatible findings inspector.
 *
 * Fetches findings for the active scan root through the web app's own
 * `/api/scan` proxy, then filters / sorts them with the pure helpers in
 * `lib/findings.ts` (case-insensitive substring matching, deterministic total
 * ordering). A 503 from the proxy renders the cold-start state instead of
 * throwing.
 *
 * Two consistency rules this panel is built around, both lifted straight from
 * the design audit's ranked defects:
 *
 * 1. **The severity chips and the table always agree.** Chip counts are
 *    recomputed against the *other* active filters (rule, file, free text) but
 *    deliberately ignore the severity filter itself. With no severity chip
 *    pressed the chips therefore sum to exactly the number of rows on screen,
 *    and with one pressed that chip's own count is the row count — instead of
 *    the old behaviour where the chips summed to the unfiltered 19 while the
 *    table showed 4 rows and the badge read "4 findings / 19 total".
 * 2. **The count copy is never ambiguous.** The badge keeps the exact
 *    `N findings / M total` string the E2E suite asserts, and a sibling element
 *    spells out which filters are shaping `N` right now, so a failed filter and
 *    an empty scan can never look alike.
 */

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import {
  filterFindings,
  locationLabel,
  sortFindings,
  type FindingSortKey,
  type SortDirection,
} from "@/lib/findings";
import { DEFAULT_SCAN_PATH } from "@/lib/defaults";
import {
  SEVERITY_ORDER,
  asSeverity,
  type Finding,
  type Severity,
} from "@/lib/types";
import PanelState from "./PanelState";
import SeverityChip, { SeverityGlyph } from "./SeverityChip";

interface Props {
  /** Scan root passed through to the proxy (repo-root relative is fine). */
  path: string;
}

const COLUMNS: { key: FindingSortKey; label: string }[] = [
  { key: "rule", label: "Rule" },
  { key: "severity", label: "Severity" },
  { key: "resource", label: "Resource" },
  { key: "file", label: "Location" },
  { key: "message", label: "Message" },
  { key: "remediation", label: "Remediation" },
];

/**
 * Cell classes per column. The mono columns truncate (their full value stays
 * available through the cell's `title` tooltip); the two prose columns wrap.
 */
const CELL_CLASS: Record<FindingSortKey, string> = {
  rule: "mono cell-truncate-cell",
  severity: "cell-severity",
  resource: "mono cell-truncate-cell",
  file: "mono cell-truncate-cell",
  message: "cell-message",
  remediation: "remediation",
};

/** Cell content per column, kept beside {@link COLUMNS} so the two stay in sync. */
const CELL_RENDER: Record<FindingSortKey, (finding: Finding) => ReactNode> = {
  rule: (finding) => <TruncatedCell value={finding.rule_id} />,
  severity: (finding) => <SeverityChip severity={finding.severity} />,
  resource: (finding) => <TruncatedCell value={finding.resource} />,
  file: (finding) => <TruncatedCell value={locationLabel(finding)} />,
  message: (finding) => finding.message,
  remediation: (finding) => finding.remediation || "—",
};

function normalizeFindings(value: unknown): Finding[] {
  if (!Array.isArray(value)) return [];
  const findings: Finding[] = [];
  for (const entry of value as unknown[]) {
    if (typeof entry !== "object" || entry === null) continue;
    const raw = entry as Record<string, unknown>;
    findings.push({
      rule_id: typeof raw.rule_id === "string" ? raw.rule_id : "—",
      severity: asSeverity(raw.severity),
      message: typeof raw.message === "string" ? raw.message : "",
      resource: typeof raw.resource === "string" ? raw.resource : "—",
      file: typeof raw.file === "string" ? raw.file : null,
      line: typeof raw.line === "number" ? raw.line : null,
      remediation:
        typeof raw.remediation === "string" ? raw.remediation : "",
    });
  }
  return findings;
}

/** A truncated cell whose full value stays reachable through its tooltip. */
function TruncatedCell({ value }: { value: string }) {
  return (
    <span className="cell-truncate" title={value}>
      <span className="cell-truncate__text">{value}</span>
    </span>
  );
}

export default function FindingsTable({ path }: Props) {
  const router = useRouter();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloadToken, setReloadToken] = useState(0);

  const [ruleId, setRuleId] = useState("");
  const [file, setFile] = useState("");
  const [text, setText] = useState("");
  const [severities, setSeverities] = useState<Severity[]>([]);
  const [sortKey, setSortKey] = useState<FindingSortKey>("severity");
  const [sortDir, setSortDir] = useState<SortDirection>("asc");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    (async () => {
      try {
        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ path }),
          cache: "no-store",
        });
        const payload = await response.json().catch(() => null);
        if (cancelled) return;
        if (!response.ok) {
          const detail =
            typeof (payload as { detail?: unknown })?.detail === "string"
              ? ((payload as { detail: string }).detail)
              : `scanner returned ${response.status}`;
          setFindings([]);
          setError(detail);
          return;
        }
        setFindings(
          normalizeFindings((payload as { findings?: unknown })?.findings),
        );
      } catch {
        if (cancelled) return;
        setFindings([]);
        setError("could not reach the scanner API");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [path, reloadToken]);

  /**
   * The set the severity chips count: every finding the *other* filters leave
   * standing. Deliberately excludes the severity filter so the chips and the
   * table never disagree (see the module comment).
   */
  const baseSet = useMemo(
    () => filterFindings(findings, { ruleId, file, text }),
    [findings, ruleId, file, text],
  );

  const severityCounts = useMemo(() => {
    const counts = new Map<Severity, number>();
    for (const severity of SEVERITY_ORDER) counts.set(severity, 0);
    for (const finding of baseSet) {
      counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    }
    return counts;
  }, [baseSet]);

  const visible = useMemo(
    () =>
      sortFindings(
        filterFindings(findings, {
          severities,
          ruleId,
          file,
          text,
        }),
        sortKey,
        sortDir,
      ),
    [findings, severities, ruleId, file, text, sortKey, sortDir],
  );

  const filtersActive =
    severities.length > 0 ||
    ruleId.trim().length > 0 ||
    file.trim().length > 0 ||
    text.trim().length > 0;

  const activeFilterCopy = useMemo(() => {
    if (!filtersActive) return "no filters";
    const parts: string[] = [];
    if (severities.length > 0) parts.push(`severity ${severities.join(" / ")}`);
    if (ruleId.trim().length > 0) parts.push(`rule ${ruleId.trim()}`);
    if (file.trim().length > 0) parts.push(`location ${file.trim()}`);
    if (text.trim().length > 0) parts.push(`text “${text.trim()}”`);
    return parts.join(" · ");
  }, [filtersActive, severities, ruleId, file, text]);

  function toggleSeverity(severity: Severity): void {
    setSeverities((current) =>
      current.includes(severity)
        ? current.filter((entry) => entry !== severity)
        : [...current, severity],
    );
  }

  function toggleSort(key: FindingSortKey): void {
    if (key === sortKey) {
      setSortDir((current) => (current === "asc" ? "desc" : "asc"));
      return;
    }
    setSortKey(key);
    setSortDir("asc");
  }

  function resetFilters(): void {
    setSeverities([]);
    setRuleId("");
    setFile("");
    setText("");
  }

  function renderBody() {
    if (loading) {
      return (
        <PanelState
          variant="loading"
          title={`Scanning ${path}…`}
          loadingLabel="Applying the rule catalogue to every file in the scan root"
        />
      );
    }

    if (error) {
      return (
        <PanelState
          variant="error"
          title="Findings unavailable"
          body="The scanner did not return findings for this scan root. Check the path, retry the request, or fall back to the bundled fixture set — a free-tier instance can also still be waking up."
          detail={error}
          actions={
            <>
              <button
                type="button"
                className="ghost-button"
                onClick={() => setReloadToken((token) => token + 1)}
              >
                Retry scan
              </button>
              <button
                type="button"
                className="ghost-button"
                onClick={() =>
                  router.push(`/?path=${encodeURIComponent(DEFAULT_SCAN_PATH)}`)
                }
              >
                Scan bundled fixtures
              </button>
            </>
          }
        />
      );
    }

    if (findings.length === 0) {
      return (
        <PanelState
          variant="empty"
          title="No findings — clean result"
          body="The scanner reported no drift for this scan root. That is a real result, not a failure: neither the rule catalogue nor the resource graph produced a finding."
        />
      );
    }

    if (visible.length === 0) {
      return (
        <PanelState
          variant="empty"
          title="No findings match these filters"
          body={`${baseSet.length} of ${findings.length} findings survive the rule, location and text filters, but none of them is in the selected severity.`}
          actions={
            <button type="button" className="ghost-button" onClick={resetFilters}>
              Clear filters
            </button>
          }
        />
      );
    }

    return (
      <div className="table-wrap">
        <table className="table">
          <caption className="visually-hidden">
            Findings for the active scan root. Column headers are buttons that
            sort the table.
          </caption>
          <thead>
            <tr>
              {COLUMNS.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  aria-sort={
                    sortKey === column.key
                      ? sortDir === "asc"
                        ? "ascending"
                        : "descending"
                      : "none"
                  }
                >
                  <button
                    type="button"
                    className="th-sort"
                    onClick={() => toggleSort(column.key)}
                  >
                    <span className="th-sort__label">{column.label}</span>
                    <span className="th-sort__arrow" aria-hidden="true">
                      {sortKey === column.key
                        ? sortDir === "asc"
                          ? "▲"
                          : "▼"
                        : ""}
                    </span>
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((finding, index) => (
              <tr key={`${finding.rule_id}-${finding.resource}-${index}`}>
                {COLUMNS.map((column) => (
                  <td
                    key={column.key}
                    data-label={column.label}
                    className={CELL_CLASS[column.key]}
                  >
                    {CELL_RENDER[column.key](finding)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <section className="panel">
      <header className="panel-head">
        <h2 className="panel-title">Findings</h2>
        <span className="panel-meta">
          <span className="badge">
            {visible.length} findings / {findings.length} total
          </span>
          <span className="panel-meta__context">{activeFilterCopy}</span>
        </span>
      </header>

      <div className="filters">
        <div className="filters-row">
          <label className="field">
            <span>Search</span>
            <input
              type="search"
              value={text}
              placeholder="rule, resource, message…"
              onChange={(event) => setText(event.target.value)}
            />
          </label>
          <label className="field">
            <span>Rule</span>
            <input
              type="search"
              value={ruleId}
              placeholder="DG0"
              onChange={(event) => setRuleId(event.target.value)}
            />
          </label>
          <label className="field">
            <span>File</span>
            <input
              type="search"
              value={file}
              placeholder="main.tf"
              onChange={(event) => setFile(event.target.value)}
            />
          </label>
          <button
            type="button"
            className="ghost-button"
            onClick={resetFilters}
            disabled={!filtersActive}
          >
            Clear filters
          </button>
        </div>
        <div className="filters-row filters-row--chips">
          <span className="filters-row__label">Severity</span>
          {SEVERITY_ORDER.map((severity) => {
            const count = severityCounts.get(severity) ?? 0;
            const active = severities.includes(severity);
            return (
              <button
                key={severity}
                type="button"
                className={`chip chip--severity chip--severity-${severity.toLowerCase()}${active ? " chip--active" : ""}`}
                aria-pressed={active}
                onClick={() => toggleSeverity(severity)}
              >
                <SeverityGlyph severity={severity} />
                <span className="chip__label">{severity}</span>
                <span className="chip-count">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="panel-body">{renderBody()}</div>
    </section>
  );
}