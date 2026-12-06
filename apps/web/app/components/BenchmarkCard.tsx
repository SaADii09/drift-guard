"use client";

/**
 * TerraGoat benchmark card — a static artifact, explicitly not this scan.
 *
 * Reads `benchmarks/results.json` through the web app's own `/api/benchmark`
 * proxy (read fresh on every request, `Cache-Control: no-store`) and renders:
 *   - median / min / max / mean scan time,
 *   - peak RSS, humanized,
 *   - finding recall against the expected fixture baseline,
 *   - a comparison bar against the Trivy / Checkov reference figures that live in
 *     the data's `reference_not_measured` block. Those tools were NOT measured in
 *     this run, so their rows keep the exact reference string and carry the label
 *     the data itself uses: "reference, not measured".
 *
 * The design audit's #1 ranked defect was that a failed scan still rendered
 * healthy benchmark numbers, so the card read as if the failed scan had
 * succeeded. The fix is structural, not cosmetic: the card never touches scan
 * state at all, and its header says in words that it describes the *last
 * recorded benchmark run*. It is also the only place in the app where a
 * solid bar means "measured" and a hatched bar means "reference, not measured",
 * and that mapping gets its own legend so it can be read without colour.
 */

import { useEffect, useState } from "react";
import {
  approxSecondsFromReference,
  formatBytes,
  formatMs,
  formatPercent,
} from "@/lib/format";
import PanelState from "./PanelState";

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

  const panelShell = (children: React.ReactNode): React.ReactNode => (
    <section className="panel">
      <header className="panel-head">
        <h2 className="panel-title">TerraGoat Benchmark</h2>
        <span className="panel-meta">
          <span className="bench-scope">last benchmark run</span>
        </span>
      </header>
      {children}
    </section>
  );

  if (loading) {
    return panelShell(
      <div className="panel-body">
        <PanelState
          variant="loading"
          title="Loading benchmark results…"
          loadingLabel="Reading the committed results file"
        />
      </div>,
    );
  }

  if (error || !data) {
    return panelShell(
      <div className="panel-body">
        <PanelState
          variant="error"
          title="Benchmark unavailable"
          body="The committed benchmark results file could not be read. The scan above is unaffected — this card is a separate static artifact and never reports on the live scan."
          detail={error ?? "no results payload"}
        />
      </div>,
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

  return panelShell(
    <div className="panel-body">
      {/* Decoupling notice: this card describes the last recorded benchmark
          run, never the scan currently on screen. */}
      <p className="bench-scope-note">
        <span className="bench-scope-tag">static artifact</span>
        Measured {runCount !== null ? `over ${runCount} runs` : "on a previous run"}
        {generatedAt ? ` on ${generatedAt.slice(0, 10)}` : ""} and committed to
        this repository. These figures describe that benchmark run — not the scan
        above, which can fail, be empty, or still be running.
      </p>

      {/* Lead tiles: the two numbers a reviewer reads first. */}
      <dl className="stat-grid stat-grid--lead">
        <div className="stat stat--lead">
          <dt>Median</dt>
          <dd>{medianMs === null ? "—" : formatMs(medianMs)}</dd>
        </div>
        <div className="stat stat--lead">
          <dt>Recall</dt>
          <dd>{recallFraction === null ? "—" : formatPercent(recallFraction)}</dd>
        </div>
      </dl>

      {/* Supporting tiles: the spread and the memory profile. */}
      <dl className="stat-grid stat-grid--support">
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
      </dl>

      <p className="bench-findings">
        {truePositives !== null ? `${truePositives} true positives` : "—"}
        {falsePositives !== null ? ` · ${falsePositives} false positives` : ""}
        {falseNegatives !== null ? ` · ${falseNegatives} false negatives` : ""}
        {expectedFindings !== null ? ` · ${expectedFindings} expected` : ""}
      </p>

      <h3 className="bench-subtitle">Wall time vs reference scanners</h3>

      <ul className="bench-legend">
        <li>
          <span className="bench-legend__bar bench-legend__bar--measured" aria-hidden="true" />
          solid bar — measured in this benchmark run
        </li>
        <li>
          <span className="bench-legend__bar bench-legend__bar--reference" aria-hidden="true" />
          hatched bar — reference, not measured
        </li>
      </ul>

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
    </div>,
  );
}