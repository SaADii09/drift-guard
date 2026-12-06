# DriftGuard — Design Audit Report (Task #23, Stage 1 Baseline)

**Repo:** `drift-guard` · **Web app:** `apps/web` (Next ^15.3.0, React ^19.3.1, TypeScript ^6.0.3, **plain CSS — no Tailwind**, `@playwright/test` 1.65.2 → chromium 1255 cached)
**Date:** 2026-12-06 · **Owner:** `worker-drift-guard`
**Baseline evidence:** `docs/screenshots/before/` (6 PNGs, committed `1f1679e` — the before-proof)
**Baseline result: 4.8 / 10 average — HARD BAR BREACHED on all four of the <9.0 dimensions (four dimensions at 4/10).**

---

## 1. Baseline 10-dimension scores (/10)

Method: `vision-qa` pixel roast of all six baseline screenshots + code audit of `apps/web`
(`globals.css` is 768 lines and IS the entire design system). Scores are honest, not aspirational.

| # | Dimension | Before | What caps it today (evidence) |
|---|---|---|---|
| 1 | Typography & font hierarchy | **4** | Single system-ui stack; `next/font` never loaded; no modular scale (14 ad-hoc font sizes 1.75rem→0.65rem); `tabular-nums` copied inline 6× instead of a token |
| 2 | Colour system & contrast | **5** | Dark-only; semantic use loose (accent blue #4da3ff for brand AND actions); no AA/AAA verification anywhere; `body` re-hardcodes literals instead of tokens; SVG marker fills hardcode hexes (`#4b5566` is not even a token) |
| 3 | Borders, surfaces & elevation | **5** | Flat, no shadow scale; hairline discipline unproven; `color-mix` tint percentages are magic numbers at 7 sites |
| 4 | Headings, spacing & visual rhythm | **5** | Zero spacing tokens (~20 ad-hoc padding/gap values); no 4/8px scale; **no single focal point** — title, graph, findings and benchmark all compete |
| 5 | Layout & information IA | **6** | Logical scan→panels→benchmark flow, but the graph panel wastes ~1/3 width on an empty canvas; findings table is one dense unpaginated list |
| 6 | Multi-device responsiveness | **5** | Only 2 max-width breakpoints (1080/720), desktop-first, none tokenised; single 1440×900 E2E viewport; mobile/tablet unverified |
| 7 | Readability & microcopy | **6** | Error state exists but exposes raw OS text ("os error 3"), no retry CTA; loading/empty states are plain paragraphs; severity pills (19) contradict the filtered table (4 rows) |
| 8 | Interactive states & motion | **4** | Zero `transition` declarations — hover is an instant brightness swap; only inputs have custom `:focus-visible`; everything else rides UA defaults |
| 9 | Accessibility & keyboard UX | **4** | Severity is colour-only inside the graph legend affordance set; async panels lack `role="status"`/`aria-live`; graph is a single `role="img"` — nodes not keyboard-reachable; no skip link |
| 10 | Portfolio "wow" & craft | **4** | Generic dark SaaS template (six equal stat cards, blue primary); zero distinctive SOC identity; not AI-slop, but not memorable |

**Average: (4+5+5+5+6+5+6+4+4+4)/10 = 4.8** — far below the ≥9.5 exit bar; four dimensions below the 9.0 floor.

### Ranked defects (roast + code audit combined)

1. **Misleading error state** (`error-state.png`): on scan failure the TerraGoat Benchmark card still renders healthy numbers (14.95 ms, RECALL 100%, "MEASURED"). A security tool must never imply a failed scan succeeded.
2. **Dead attack-graph centrepiece** (`attack-graph.png`): 0 edges, near-invisible low-contrast node dots, no empty-state copy or illustration — the motif canvas communicates nothing.
3. **Findings filter/pills inconsistency** (`findings.png`): severity chips sum to 19 while the table shows 4 filtered rows; "4 findings / 19 total" is ambiguous.
4. **No custom type**: system-ui everywhere — the strongest, cheapest identity lever is unused.
5. **No token system**: no spacing/type/z/motion/focus/tint scales; severity = 4 bare colour tokens, no contrast audit, no non-colour rank cue.
6. **Cold-start state is not designed** — a mislabeled screenshot name (`cold-start-banner-healthy.png` shows the healthy dashboard; no cold-start screen exists).
7. **E2E blind spot**: `document.documentElement.scrollWidth <= window.innerWidth` exists nowhere; no narrow-viewport project — responsiveness cannot regress because it is never tested.

---

## 2. Ordered fix list (the Stage 2 brief)

Identity per playbook §2.1: **SOC wallboard** — signature accent critical-red `#DC2626`, text `#E2E8F0` on `#0D1117`-class dark, **IBM Plex Mono** UI-wide + **IBM Plex Sans** headings, SVG attack-graph as the centrepiece, severity chips + blast-radius arcs. Shared portfolio frame only (wordmark `SAAD AHMAD` top-left, nav `Work · Resume · Contact` top-right, footer with repo name + one-line "what it proves" + GitHub handle, 8px grid, one shared focus ring). Interiors stay bespoke.

1. **Fonts**: IBM Plex Mono (UI-wide default, all IDs/ports/CVEs/paths/metrics) + IBM Plex Sans (headings) via `next/font` (`display: "swap"`, `adjustFontFallback`), CSS variables wired into the token file; body uses the variables, never literals.
2. **Token system** in `globals.css`: full semantic layers — colour (surface/text/muted/accent/status/severity incl. on-colour + tint pairs), spacing (4/8px scale), type scale (fluid `clamp()` steps), radii, z-index, motion (duration/ease), focus-ring, breakpoints. Every hardcoded value in the audit's inventory migrates to a token; document each token inline.
3. **Severity system with a non-colour rank cue**: each severity chip carries a glyph/shape + word (never colour alone), tinted background + border pair, AA-verified contrast on panel (record measured ratios; `--sev-low` #6fa8dc ≈ 4.6:1 is the tightest — fix if <4.5 on its tint).
4. **Attack-graph centrepiece**: designed empty state ("No blast paths found" with explanation + guidance), AA-contrast nodes, blast-radius arcs that survive 375px, keyboard-reachable nodes (focusable with visible ring + `aria-label`), legend with non-colour cues, SVG marker fills moved to tokens (`#4b5566` → token, `#f5a524` → token).
5. **Benchmark card decoupled from live-scan state**: label it explicitly as the last benchmark run (static artifact, not this scan) so a failed scan cannot read as success; measured-vs-reference keeps text tags; stat tiles get visual hierarchy (Median + Recall lead); bars get a hatch legend if the pattern stays.
6. **Findings consistency**: severity chips reflect the *filtered* set; badge copy made unambiguous ("N of M findings" + filter context); long Windows paths truncate with a title/copy affordance; strict tabular alignment; filter row never wraps into the table.
7. **Designed states everywhere**: loading (min-height reserved, CLS-safe), empty, and error (user-friendly copy + retry/change-path CTA, never raw OS errors) for graph, findings, benchmark, and a designed cold-start state for the health banner.
8. **Interaction layer**: one tokenised `:focus-visible` ring shared by inputs/buttons/chips/sort headers; purposeful hover/active/disabled transitions under a `--motion-*` token set; `prefers-reduced-motion` covers all motion; `role="status"`/`aria-live` on all async panels.
9. **Responsive discipline**: grid collapse tokens, 375/768/1440 verified, zero horizontal overflow (long paths truncate gracefully), graph + benchmark survive mobile.
10. **Portfolio frame**: header (wordmark + nav) and footer ("what it proves" + handle) per the shared-chrome spec; 8px spacing grid enforced; one skip link; `<html>` gains `color-scheme` + themeColor.
11. **E2E hardening**: add the missing `scrollWidth <= window.innerWidth` assertion on **every** viewport, a narrow-viewport project (390px), and keep all six existing screenshot names/specs intact.

**Gate:** average ≥ 9.5/10 with zero dimensions < 9.0 on the rebuilt UI, verified by Roast Pass #2 on built output (not pixels of this baseline), zero console/layout/test regressions.