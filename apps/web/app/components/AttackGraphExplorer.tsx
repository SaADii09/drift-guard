"use client";

/**
 * Attack-Path Graph Explorer — the wallboard's centrepiece.
 *
 * Renders the scanner's `GraphData` as hand-rolled SVG (no d3, no graph library):
 *   - a deterministic layered layout from `lib/graph-layout.ts`,
 *   - neutral resource nodes with straight arrow edges,
 *   - blast-path origins in the critical-red family,
 *   - every `BlastPath.hops` chain drawn on top in the same family,
 *   - native SVG `<title>` tooltips per node and per edge,
 *   - every node keyboard-reachable with a visible focus ring and its own
 *     `aria-label`.
 *
 * Two things make it survive a real deployment rather than a demo:
 *
 * 1. **A designed empty state.** A scan whose resources have no resolvable
 *    reference between them produces nodes but zero edges and zero blast paths.
 *    That is the honest result, and it gets an explainer plus guidance instead
 *    of an empty canvas.
 * 2. **An adaptive layout width.** The drawing scales to the panel (so it can
 *    never cause horizontal overflow at any viewport) and the horizontal
 *    spacing is derived from the measured panel width, so the rail keeps a
 *    readable node size from 1440px down to 375px instead of shrinking to dust.
 *
 * Data is fetched through the web app's own `/api/graph` proxy, so a sleeping or
 * missing scanner degrades into an inline designed state instead of a crash.
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  NODE_RADIUS,
  blastChains,
  blastOrigins,
  layoutGraph,
  type GraphLayout,
} from "@/lib/graph-layout";
import { DEFAULT_SCAN_PATH } from "@/lib/defaults";
import type { GraphData, GraphNode } from "@/lib/types";
import PanelState from "./PanelState";

interface Props {
  /** Scan root passed through to the proxy (repo-root relative is fine). */
  path: string;
}

interface PositionedNode {
  id: string;
  x: number;
  y: number;
}

interface EdgeGeometry {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  visible: boolean;
}

/** Node label size in the drawing's own coordinate system. */
const LABEL_FONT_SIZE = 13;

/** Label size in the drawing's own coordinate system. */
const LABEL_MAX_CHARS = 24;
const LABEL_MIN_CHARS = 8;

/** Panel width assumed before the first measurement lands (desktop-ish). */
const ASSUMED_STAGE_WIDTH = 1180;

/** Below this panel width the rail is drawn compact and without text labels. */
const COMPACT_STAGE_WIDTH = 560;

/** Trims an edge to the node circles at both ends so arrowheads read clearly. */
function edgeGeometry(from: PositionedNode, to: PositionedNode): EdgeGeometry {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const length = Math.hypot(dx, dy);
  const safe = length > 0 ? length : 1;
  const ux = dx / safe;
  const uy = dy / safe;
  return {
    x1: from.x + ux * NODE_RADIUS,
    y1: from.y + uy * NODE_RADIUS,
    x2: to.x - ux * (NODE_RADIUS + 8),
    y2: to.y - uy * (NODE_RADIUS + 8),
    visible: length > NODE_RADIUS * 2,
  };
}

/** Short node label: the local resource name (everything after the last dot). */
function shortLabel(node: GraphNode, maxChars: number): string {
  const parts = node.address.split(".");
  const label = parts.length > 1 ? parts[parts.length - 1] : node.address;
  const limit = Math.max(
    LABEL_MIN_CHARS,
    Math.min(LABEL_MAX_CHARS, maxChars),
  );
  return label.length > limit ? `${label.slice(0, limit - 1)}…` : label;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

function normalizeGraph(payload: unknown): GraphData | null {
  if (typeof payload !== "object" || payload === null) return null;
  const raw = payload as Partial<GraphData>;
  if (!Array.isArray(raw.nodes)) return null;
  return {
    nodes: raw.nodes as GraphNode[],
    edges: Array.isArray(raw.edges) ? raw.edges : [],
    shortest_blast_paths: Array.isArray(raw.shortest_blast_paths)
      ? raw.shortest_blast_paths
      : [],
  };
}

interface GraphGeometry {
  layout: GraphLayout;
  /** Horizontal node spacing the layout was built with. */
  spacingX: number;
  /** Characters that fit between two neighbouring node labels. */
  labelChars: number;
  /** True on narrow panels, where node text is dropped to stay legible. */
  compact: boolean;
}

/** One legend swatch: shape carries the meaning, colour only reinforces it. */
function LegendSwatch({ variant }: { variant: "origin" | "node" | "edge" | "blast" }) {
  return (
    <span className={`legend-swatch legend-swatch--${variant}`} aria-hidden="true">
      <svg viewBox="0 0 18 12" width="18" height="12" focusable="false" aria-hidden="true">
        {variant === "origin" ? (
          <>
            <circle className="sw-origin-fill" cx="9" cy="6" r="4.6" />
            <circle className="sw-origin-ring" cx="9" cy="6" r="4.6" />
          </>
        ) : null}
        {variant === "node" ? <circle className="sw-node" cx="9" cy="6" r="4.6" /> : null}
        {variant === "edge" ? (
          <>
            <line className="sw-edge" x1="0.6" y1="6" x2="13" y2="6" />
            <path className="sw-arrow" d="M11.4 3 L15 6 L11.4 9 Z" />
          </>
        ) : null}
        {variant === "blast" ? (
          <line className="sw-blast" x1="0.6" y1="6" x2="15" y2="6" />
        ) : null}
      </svg>
    </span>
  );
}

export default function AttackGraphExplorer({ path }: Props) {
  const router = useRouter();
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloadToken, setReloadToken] = useState(0);
  const [stageWidth, setStageWidth] = useState<number | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);

  // Measure the drawing stage so the rail can be laid out for the width it
  // actually has. This is what keeps the graph legible from 1440 to 375.
  useEffect(() => {
    const element = stageRef.current;
    if (!element) return;
    const measure = (): void => {
      const width = Math.round(element.getBoundingClientRect().width);
      if (width > 0) setStageWidth(width);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    (async () => {
      try {
        const response = await fetch(`/api/graph?path=${encodeURIComponent(path)}`, {
          cache: "no-store",
        });
        const payload = await response.json().catch(() => null);
        if (cancelled) return;
        if (!response.ok) {
          const detail =
            typeof (payload as { detail?: unknown })?.detail === "string"
              ? ((payload as { detail: string }).detail)
              : `scanner returned ${response.status}`;
          setGraph(null);
          setError(detail);
          return;
        }
        setGraph(normalizeGraph(payload));
      } catch {
        if (cancelled) return;
        setGraph(null);
        setError("could not reach the scanner API");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [path, reloadToken]);

  const origins = useMemo(
    () => blastOrigins(graph?.shortest_blast_paths ?? []),
    [graph],
  );

  const geometry = useMemo<GraphGeometry | null>(() => {
    if (!graph) return null;
    // The first pass learns the widest row; spacing only moves nodes, it never
    // changes levels or ordering, so the second pass is still deterministic.
    const probe = layoutGraph(graph.nodes, graph.edges, origins);
    if (probe.nodes.length === 0) return null;

    const widestRow = probe.nodes.reduce(
      (widest, node) => Math.max(widest, node.index + 1),
      1,
    );
    const availableWidth = stageWidth ?? ASSUMED_STAGE_WIDTH;
    const compact = availableWidth < COMPACT_STAGE_WIDTH;
    const padding = compact ? 64 : 108;
    const spacingY = 210;
    const targetScale = 0.8;
    const spacingX = clamp(
      (availableWidth / targetScale - padding * 2) / widestRow,
      40,
      230,
    );
    const layout = layoutGraph(graph.nodes, graph.edges, origins, {
      spacingX,
      spacingY,
      padding,
    });
    const labelChars = Math.max(
      LABEL_MIN_CHARS,
      Math.min(LABEL_MAX_CHARS, Math.floor(spacingX / (LABEL_FONT_SIZE * 0.62))),
    );
    return { layout, spacingX, labelChars, compact };
  }, [graph, origins, stageWidth]);

  const positions = useMemo(
    () =>
      new Map(
        (geometry?.layout.nodes ?? []).map((node) => [
          node.id,
          { id: node.id, x: node.x, y: node.y },
        ]),
      ),
    [geometry],
  );

  const chains = useMemo(
    () => blastChains(graph?.shortest_blast_paths ?? []),
    [graph],
  );

  const blastPathCount = graph?.shortest_blast_paths.length ?? 0;
  const hasNodes = (geometry?.layout.nodes.length ?? 0) > 0;

  function renderBody() {
    if (loading) {
      return (
        <PanelState
          variant="loading"
          title="Building resource graph…"
          loadingLabel="Layering resources and resolving reference edges"
        />
      );
    }

    if (error) {
      return (
        <PanelState
          variant="error"
          title="Graph unavailable"
          body="The scanner did not return a resource graph for this scan root. Check the path, retry the request, or fall back to the bundled fixture set — a free-tier instance can also still be waking up."
          detail={error}
          actions={
            <>
              <button
                type="button"
                className="ghost-button"
                onClick={() => setReloadToken((token) => token + 1)}
              >
                Retry graph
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

    if (!hasNodes || !geometry) {
      return (
        <PanelState
          variant="empty"
          title="No resource graph yet"
          body="Run a scan to build the attack-path graph. Resources appear here once the scanner has parsed the scan root, and reference or containment edges between them are drawn as arrows."
          actions={
            <button
              type="button"
              className="ghost-button"
              onClick={() =>
                router.push(`/?path=${encodeURIComponent(DEFAULT_SCAN_PATH)}`)
              }
            >
              Scan bundled fixtures
            </button>
          }
        />
      );
    }

    const { layout, compact, labelChars } = geometry;

    return (
      <>
        {blastPathCount === 0 ? (
          <div className="graph-empty">
            <svg
              className="graph-empty__glyph"
              viewBox="0 0 48 24"
              width="48"
              height="24"
              aria-hidden="true"
              focusable="false"
            >
              <circle className="graph-empty__node" cx="12" cy="12" r="6" />
              <circle className="graph-empty__node" cx="36" cy="12" r="6" />
              <line
                className="graph-empty__break"
                x1="19"
                y1="12"
                x2="29"
                y2="12"
              />
            </svg>
            <div className="graph-empty__copy">
              <p className="graph-empty__title">No blast paths found</p>
              <p className="graph-empty__body">
                Every resource in this scan stands alone. The scanner resolved no
                reference or containment edge that reaches another resource, so
                there is no path from any origin and nothing to traverse.
              </p>
              <p className="graph-empty__hint">
                A blast path needs at least one resolvable reference — for
                example an IAM policy attached to a role, or a security group
                wired to an instance. Point the scan root at such a tree to draw
                blast-radius arcs; the {layout.nodes.length} resources above are
                still listed, each focusable for its address and type.
              </p>
            </div>
          </div>
        ) : null}

        <svg
          className="graph-svg"
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          role="group"
          aria-label={`Resource graph with ${layout.nodes.length} nodes and ${layout.edges.length} edges`}
        >
          <desc>
            Each resource node is focusable; its accessible name carries the
            resource address and type. Reference and containment edges are drawn
            as solid arrows, blast paths as dashed red arcs.
          </desc>

          <defs>
            <marker
              id="dg-arrow-edge"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="4"
              markerHeight="4"
              orient="auto-start-reverse"
            >
              <path
                className="marker-arrow marker-arrow--edge"
                d="M 0 0 L 10 5 L 0 10 z"
              />
            </marker>
            <marker
              id="dg-arrow-blast"
              viewBox="0 0 10 10"
              refX="9"
              refY="5"
              markerWidth="4.5"
              markerHeight="4.5"
              orient="auto-start-reverse"
            >
              <path
                className="marker-arrow marker-arrow--blast"
                d="M 0 0 L 10 5 L 0 10 z"
              />
            </marker>
          </defs>

          {layout.edges.map((edge) => {
            const from = positions.get(edge.from);
            const to = positions.get(edge.to);
            if (!from || !to) return null;
            const geometryForEdge = edgeGeometry(from, to);
            if (!geometryForEdge.visible) return null;
            return (
              <line
                key={`${edge.from}->${edge.to}`}
                className="graph-edge"
                x1={geometryForEdge.x1}
                y1={geometryForEdge.y1}
                x2={geometryForEdge.x2}
                y2={geometryForEdge.y2}
                markerEnd="url(#dg-arrow-edge)"
              >
                <title>{`${edge.from} → ${edge.to} (${edge.kind})`}</title>
              </line>
            );
          })}

          {chains.map((chain, index) => {
            const from = positions.get(chain.from);
            const to = positions.get(chain.to);
            if (!from || !to) return null;
            const geometryForChain = edgeGeometry(from, to);
            if (!geometryForChain.visible) return null;
            return (
              <line
                key={`blast-${chain.pathIndex}-${index}`}
                className="graph-edge graph-edge--blast"
                x1={geometryForChain.x1}
                y1={geometryForChain.y1}
                x2={geometryForChain.x2}
                y2={geometryForChain.y2}
                markerEnd="url(#dg-arrow-blast)"
              >
                <title>{`Blast path ${chain.pathIndex + 1}: ${chain.from} → ${chain.to}`}</title>
              </line>
            );
          })}

          {layout.nodes.map((node, index) => (
            <g
              key={node.id}
              className={
                node.origin
                  ? "graph-node graph-node--origin"
                  : node.isolated
                    ? "graph-node graph-node--isolated"
                    : "graph-node"
              }
              tabIndex={0}
              role="img"
              aria-label={`${node.address} — ${node.resource_type}${node.isolated ? " — no path from any origin" : ""}`}
            >
              <title>{`${node.address}\n${node.resource_type}${node.isolated ? "\n(no path from any origin)" : ""}`}</title>
              <circle cx={node.x} cy={node.y} r={NODE_RADIUS} />
              {compact ? null : (
                <text
                  x={node.x}
                  y={
                    index % 2 === 0
                      ? node.y + NODE_RADIUS + 18
                      : node.y - NODE_RADIUS - 12
                  }
                  textAnchor="middle"
                >
                  {shortLabel(node, labelChars)}
                </text>
              )}
            </g>
          ))}
        </svg>
      </>
    );
  }

  return (
    <section className="panel panel--stage">
      <header className="panel-head">
        <h2 className="panel-title">Attack-Path Graph</h2>
        <span className="panel-meta">
          {loading || error
            ? "—"
            : `${geometry?.layout.nodes.length ?? 0} nodes · ${geometry?.layout.edges.length ?? 0} edges · ${blastPathCount} blast paths`}
        </span>
      </header>
      <div className="panel-body graph-stage" ref={stageRef}>
        {renderBody()}
      </div>
      <ul className="graph-legend">
        <li>
          <LegendSwatch variant="origin" />
          Blast-path origin
        </li>
        <li>
          <LegendSwatch variant="node" />
          Resource
        </li>
        <li>
          <LegendSwatch variant="edge" />
          Reference / containment
        </li>
        <li>
          <LegendSwatch variant="blast" />
          Blast path
        </li>
      </ul>
      <p className="graph-legend-note">
        Ring, plain circle, solid arrow and dashed arc are distinct shapes, so
        the legend never depends on colour alone. Every node is focusable and
        announces its address and resource type.
      </p>
    </section>
  );
}