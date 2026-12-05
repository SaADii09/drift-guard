"use client";

/**
 * TerraGoat benchmark card.
 *
 * Reads `benchmarks/results.json` through the web app's own `/api/benchmark`
 * proxy (read fresh on every request, `Cache-Control: no-store`) and renders:
 *   - median / min / max scan time,
 *   - peak RSS, humanized,
 *   - finding recall against the expected fixture baseline,
 *   - a comparison bar against the Trivy / Checkov reference figures that live in
 *     the data's `reference_not_measured` block. Those tools were NOT measured in
 *     this run, so their rows keep the exact reference string and carry the label
 *     the data itself uses: "reference, not measured".
 */

import { useEffect, useState } from "react";
import {
  approxSecondsFromReference,
  formatBytes,
  formatMs,
  formatPercent,
} from "@/lib/format";

type Json = Record<string, unknown>;

interface ComparisonRow {
  key: string;
  name: string;
  value: string;
  measured: boolean;
  seconds: number | null;
  source: string | null;
}

function jsonObject(value: unknown): Json | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Json)
    : null;
}

function readNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function readString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value : null;
}

/** Human-readable label for a snake_case reference key (`checkov` -> `Checkov`). */
function niceName(key: string): string {
  return key.charAt(0).toUpperCase() + key.slice(1);
}

export default function BenchmarkCard() {
  const [data, setData] = useState<Json | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        const response = await fetch("/api/benchmark", { cache: "no-store" });
        const payload = await response.json().catch(() => null);
        if (cancelled) return;
        if (!response.ok) {
          const detail =
            typeof (payload as { detail?: unknown })?.detail === "string"
              ? ((payload as { detail: string }).detail)
              : `api returned ${response.status}`;
          setData(null);
          setError(detail);
          return;
        }
        setData(jsonObject(payload));
      } catch {
        if (cancelled) return;
        setData(null);
        setError("could not read the benchmark results file");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  if (loading) {
    return (
      <section className="panel">
        <header className="panel-head">
          <h2 className="panel-title">TerraGoat Benchmark</h2>
        </header>
        <div className="panel-body">
          <p className="empty">Loading benchmark results…</p>
        </div>
      </section>
    );
  }

  if (error || !data) {
    return (
      <section className="panel">
        <header className="panel-head">
          <h2 className="panel-title">TerraGoat Benchmark</h2>
        </header>
        <div className="panel-body">
          <p className="error">
            Benchmark unavailable: {error ?? "no results payload"}
          </p>
        </div>
      </section>
    );
  }

  const timing = jsonObject(data.timing_ms) ?? {};
  const memory = jsonObject(data.memory) ?? {};
  const recall = jsonObject(data.recall) ?? {};
  const reference = jsonObject(data.reference_not_measured) ?? {};

  const medianMs = readNumber(timing.median);
  const minMs = readNumber(timing.min);
  const maxMs = readNumber(timing.max);
  const meanMs = readNumber(timing.mean);
  const peakRss = readNumber(memory.peak_child_rss_bytes);
  const recallFraction = readNumber(recall.recall);
  const truePositives = readNumber(recall.true_positives);
  const falseNegatives = readNumber(recall.false_negatives);
  const falsePositives = readNumber(recall.false_positives);
  const expectedFindings = readNumber(data.expected_findings);
  const runCount = readNumber(data.run_count) ?? readNumber(timing.runs);
  const generatedAt = readString(data.generated_at);

  const rows: ComparisonRow[] = [];
  if (medianMs !== null) {
    rows.push({
      key: "driftguard",
      name: "DriftGuard",
      value: formatMs(medianMs),
      measured: true,
      seconds: medianMs / 1000,
      source: readString(jsonObject(reference.driftguard)?.source),
    });
  }
  for (const [key, entry] of Object.entries(reference)) {
    if (key === "driftguard") continue;
    const block = jsonObject(entry);
    if (!block) continue;
    const value = readString(block.value);
    if (!value) continue;
    rows.push({
      key,
      name: niceName(key),
      value,
      measured: block.measured === true,
      seconds: approxSecondsFromReference(value),
      source: readString(block.source),
    });
  }

  const maxSeconds = Math.max(
    0,
    ...rows.map((row) => (row.seconds === null ? 0 : row.seconds)),
  );

  return (
    <section className="panel">
      <header className="panel-head">
        <h2 className="panel-title">TerraGoat Benchmark</h2>
        <span className="panel-meta">
          {runCount !== null ? `${runCount} runs` : "—"}
          {generatedAt ? ` · ${generatedAt.slice(0, 10)}` : ""}
        </span>
      </header>

      <div className="panel-body">
        <dl className="stat-grid">
          <div className="stat">
            <dt>Median</dt>
            <dd>{medianMs === null ? "—" : formatMs(medianMs)}</dd>
          </div>
          <div className="stat">
            <dt>Fastest</dt>
            <dd>{minMs === null ? "—" : formatMs(minMs)}</dd>
          </div>
          <div className="stat">
            <dt>Slowest</dt>
            <dd>{maxMs === null ? "—" : formatMs(maxMs)}</dd>
          </div>
          <div className="stat">
            <dt>Mean</dt>
            <dd>{meanMs === null ? "—" : formatMs(meanMs)}</dd>
          </div>
          <div className="stat">
            <dt>Peak RSS</dt>
            <dd title={peakRss === null ? undefined : `${peakRss} bytes`}>
              {peakRss === null ? "—" : formatBytes(peakRss)}
            </dd>
          </div>
          <div className="stat">
            <dt>Recall</dt>
            <dd>{recallFraction === null ? "—" : formatPercent(recallFraction)}</dd>
          </div>
        </dl>

        <p className="bench-findings">
          {truePositives !== null ? `${truePositives} true positives` : "—"}
          {falsePositives !== null ? ` · ${falsePositives} false positives` : ""}
          {falseNegatives !== null ? ` · ${falseNegatives} false negatives` : ""}
          {expectedFindings !== null ? ` · ${expectedFindings} expected` : ""}
        </p>

        <h3 className="bench-subtitle">Wall time vs reference scanners</h3>
        {rows.length === 0 ? (
          <p className="empty">No timing data in this benchmark run.</p>
        ) : (
          <ul className="bench-rows">
            {rows.map((row) => {
              const widthPercent =
                row.seconds === null || maxSeconds <= 0
                  ? 0
                  : Math.max(2, Math.round((row.seconds / maxSeconds) * 100));
              return (
                <li key={row.key} className="bench-row">
                  <div className="bench-row-head">
                    <span className="bench-name">{row.name}</span>
                    <span className="bench-value">
                      {row.value}
                      {row.measured ? (
                        <span className="bench-tag bench-tag--measured">measured</span>
                      ) : (
                        <span className="bench-tag bench-tag--reference">
                          reference, not measured
                        </span>
                      )}
                    </span>
                  </div>
                  <div className="bench-track">
                    <div
                      className={
                        row.measured
                          ? "bench-bar bench-bar--measured"
                          : "bench-bar bench-bar--reference"
                      }
                      style={{ width: `${widthPercent}%` }}
                    />
                  </div>
                  {row.source ? <p className="bench-source">{row.source}</p> : null}
                </li>
              );
            })}
          </ul>
        )}

        <p className="bench-footnote">
          Reference bars are approximate upper bounds parsed from the reference
          strings (for example {"<1s"} or {"~5-6s"}) because those tools were not
          run in this benchmark; only the DriftGuard bar is measured.
        </p>
      </div>
    </section>
  );
}