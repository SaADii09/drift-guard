"use client";

/**
 * SARIF-compatible findings inspector.
 *
 * Fetches findings for the active scan root through the web app's own
 * `/api/scan` proxy, then filters / sorts them with the pure helpers in
 * `lib/findings.ts` (case-insensitive substring matching, deterministic total
 * ordering). A 503 from the proxy renders the cold-start state instead of
 * throwing.
 */

import { useEffect, useMemo, useState } from "react";
import {
  filterFindings,
  locationLabel,
  sortFindings,
  type FindingSortKey,
  type SortDirection,
} from "@/lib/findings";
import {
  SEVERITY_ORDER,
  asSeverity,
  type Finding,
  type Severity,
} from "@/lib/types";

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

function severityClass(severity: Severity): string {
  return `sev-chip sev-chip--${severity.toLowerCase()}`;
}

export default function FindingsTable({ path }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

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
  }, [path]);

  const severityCounts = useMemo(() => {
    const counts = new Map<Severity, number>();
    for (const severity of SEVERITY_ORDER) counts.set(severity, 0);
    for (const finding of findings) {
      counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
    }
    return counts;
  }, [findings]);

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
      return <p className="empty">Scanning {path}…</p>;
    }
    if (error) {
      return <p className="error">Findings unavailable: {error}</p>;
    }
    if (findings.length === 0) {
      return (
        <p className="empty">
          No findings — the scanner reported a clean result for this path.
        </p>
      );
    }
    if (visible.length === 0) {
      return (
        <p className="empty">
          No findings match the current filters ({findings.length} total).
        </p>
      );
    }

    return (
      <div className="table-wrap">
        <table className="table">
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
                    {column.label}
                    <span aria-hidden="true">
                      {sortKey === column.key ? (sortDir === "asc" ? " ▲" : " ▼") : ""}
                    </span>
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((finding, index) => (
              <tr key={`${finding.rule_id}-${finding.resource}-${index}`}>
                <td className="mono">{finding.rule_id}</td>
                <td>
                  <span className={severityClass(finding.severity)}>
                    {finding.severity}
                  </span>
                </td>
                <td className="mono">{finding.resource}</td>
                <td className="mono">{locationLabel(finding)}</td>
                <td>{finding.message}</td>
                <td className="remediation">{finding.remediation}</td>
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
          {SEVERITY_ORDER.map((severity) => {
            const count = severityCounts.get(severity) ?? 0;
            const active = severities.includes(severity);
            return (
              <button
                key={severity}
                type="button"
                className={`chip ${active ? "chip--active" : ""} ${severityClass(severity)}`}
                aria-pressed={active}
                onClick={() => toggleSeverity(severity)}
              >
                {severity} <span className="chip-count">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="panel-body">{renderBody()}</div>
    </section>
  );
}