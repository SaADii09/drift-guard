/**
 * Severity chip — word + shape glyph, never colour alone.
 *
 * The design brief's hard requirement (WCAG 1.4.1: colour must never be the
 * only visual means of conveying information) is met here by pairing every
 * severity with a *distinct geometric glyph of descending visual weight*:
 *
 *   Critical  ▲  triangle  — the sharpest shape, most severe
 *   High      ◆  diamond
 *   Medium    ■  square
 *   Low       ●  circle    — the softest shape, least severe
 *
 * The glyph is drawn as inline SVG rather than a Unicode geometric-shape
 * character because neither IBM Plex Mono nor IBM Plex Sans carries U+25A2–
 * U+25CF, and a silently font-fallback glyph would be exactly the kind of
 * unverified craft this pass exists to remove.
 *
 * The chip is purely presentational: it carries no press/click semantics, so
 * callers that need a toggle (the findings severity filters) render their own
 * `<button>` around it. The glyph is `aria-hidden` and the visible word is the
 * accessible name, so assistive tech hears "Critical", not "triangle Critical".
 */

import type { Severity } from "@/lib/types";

/** Glyph shape per severity rank — the non-colour rank cue. */
const RANK_GLYPH = {
  Critical: "triangle",
  High: "diamond",
  Medium: "square",
  Low: "circle",
} as const satisfies Record<Severity, string>;

/** 1-based rank of a severity, for the tooltip copy. */
const RANK_NUMBER: Record<Severity, number> = {
  Critical: 1,
  High: 2,
  Medium: 3,
  Low: 4,
};

/** The four glyph paths, drawn inside a 12×12 box on the current colour. */
const GLYPH_PATHS: Record<(typeof RANK_GLYPH)[Severity], string> = {
  triangle: "M6 1.2 L10.8 10.2 L1.2 10.2 Z",
  diamond: "M6 1.2 L10.8 6 L6 10.8 L1.2 6 Z",
  square: "M2.2 2.2 H9.8 V9.8 H2.2 Z",
  circle: "M6 1.4 A4.6 4.6 0 1 1 5.99 1.4 Z",
};

interface SeverityGlyphProps {
  severity: Severity;
}

/** The shape-only cue. Hidden from assistive tech on purpose. */
export function SeverityGlyph({ severity }: SeverityGlyphProps) {
  const shape = RANK_GLYPH[severity];
  return (
    <svg
      className="sev-glyph"
      viewBox="0 0 12 12"
      width="9"
      height="9"
      aria-hidden="true"
      focusable="false"
    >
      <path className="sev-glyph__shape" d={GLYPH_PATHS[shape]} />
    </svg>
  );
}

interface SeverityChipProps {
  severity: Severity;
  /** Rendered after the severity word — the filter chips put a count here. */
  children?: React.ReactNode;
  /** Extra classes for the host element (e.g. `chip chip--active`). */
  className?: string;
}

/**
 * A severity chip: tinted panel pair + shape glyph + the severity word.
 * Renders the exact class contract the E2E suite asserts
 * (`.sev-chip` / `.sev-chip--<lowercase severity>`).
 */
export default function SeverityChip({
  severity,
  children,
  className,
}: SeverityChipProps) {
  const lower = severity.toLowerCase();
  const classes = ["sev-chip", `sev-chip--${lower}`, className]
    .filter(Boolean)
    .join(" ");

  return (
    <span className={classes} title={`${severity} — rank ${RANK_NUMBER[severity]} of 4`}>
      <SeverityGlyph severity={severity} />
      <span className="sev-chip__word">{severity}</span>
      {children}
    </span>
  );
}