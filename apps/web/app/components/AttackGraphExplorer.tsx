"use client";

/**
 * Attack-Path Graph Explorer.
 *
 * Renders the scanner's `GraphData` as hand-rolled SVG (no d3, no graph library):
 *   - a deterministic layered layout from `lib/graph-layout.ts`,
 *   - neutral resource nodes with straight arrow edges,
 *   - blast-path origins in the warning colour,
 *   - every `BlastPath.hops` chain drawn on top in the highlight colour,
 *   - native SVG `<title>` tooltips per node (address + resource type).
 *
 * Data is fetched through the web app's own `/api/graph` proxy, so a sleeping or
 * missing scanner degrades into an inline message instead of a crash.
 */

import { useEffect, useMemo, useState } from "react";
import {
  NODE_RADIUS,
  blastChains,
  blastOrigins,
  layoutGraph,
} from "@/lib/graph-layout";
import type { GraphData, GraphNode } from "@/lib/types";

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
function shortLabel(node: GraphNode): string {
  const parts = node.address.split(".");
  const label = parts.length > 1 ? parts[parts.length - 1] : node.address;
  return label.length > 22 ? `${label.slice(0, 21)}…` : label;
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

export default function AttackGraphExplorer({ path }: Props) {
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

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
  }, [path]);

  const origins = useMemo(
    () => blastOrigins(graph?.shortest_blast_paths ?? []),
    [graph],
  );
  const layout = useMemo(
    () => (graph ? layoutGraph(graph.nodes, graph.edges, origins) : null),
    [graph, origins],
  );
  const chains = useMemo(
    () => blastChains(graph?.shortest_blast_paths ?? []),
    [graph],
  );
  const positions = useMemo(
    () => new Map((layout?.nodes ?? []).map((node) => [node.id, node])),
    [layout],
  );

  const blastPathCount = graph?.shortest_blast_paths.length ?? 0;

  function renderBody() {
    if (loading) {
      return <p className="empty">Building resource graph…</p>;
    }
    if (error) {
      return <p className="error">Graph unavailable: {error}</p>;
    }
    if (!layout || layout.nodes.length === 0) {
      return (
        <p className="empty">
          No resource graph yet — run a scan to build the attack-path graph.
        </p>
      );
    }

    return (
      <svg
        className="graph-svg"
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        width="100%"
        role="img"
        aria-label={`Resource graph with ${layout.nodes.length} nodes and ${layout.edges.length} edges`}
      >
        <defs>
          <marker
            id="dg-arrow-edge"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#4b5566" />
          </marker>
          <marker
            id="dg-arrow-blast"
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#f5a524" />
          </marker>
        </defs>

        {layout.edges.map((edge) => {
          const from = positions.get(edge.from);
          const to = positions.get(edge.to);
          if (!from || !to) return null;
          const geometry = edgeGeometry(from, to);
          if (!geometry.visible) return null;
          return (
            <line
              key={`${edge.from}->${edge.to}`}
              className="graph-edge"
              x1={geometry.x1}
              y1={geometry.y1}
              x2={geometry.x2}
              y2={geometry.y2}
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
          const geometry = edgeGeometry(from, to);
          if (!geometry.visible) return null;
          return (
            <line
              key={`blast-${chain.pathIndex}-${index}`}
              className="graph-edge graph-edge--blast"
              x1={geometry.x1}
              y1={geometry.y1}
              x2={geometry.x2}
              y2={geometry.y2}
              markerEnd="url(#dg-arrow-blast)"
            >
              <title>{`Blast path ${chain.pathIndex + 1}: ${chain.from} → ${chain.to}`}</title>
            </line>
          );
        })}

        {layout.nodes.map((node) => (
          <g
            key={node.id}
            className={
              node.origin
                ? "graph-node graph-node--origin"
                : node.isolated
                  ? "graph-node graph-node--isolated"
                  : "graph-node"
            }
          >
            <title>{`${node.address}\n${node.resource_type}${node.isolated ? "\n(no path from any origin)" : ""}`}</title>
            <circle cx={node.x} cy={node.y} r={NODE_RADIUS} />
            <text x={node.x} y={node.y + NODE_RADIUS + 16} textAnchor="middle">
              {shortLabel({ ...node, address: node.address })}
            </text>
          </g>
        ))}
      </svg>
    );
  }

  return (
    <section className="panel">
      <header className="panel-head">
        <h2 className="panel-title">Attack-Path Graph</h2>
        <span className="panel-meta">
          {loading || error
            ? "—"
            : `${layout?.nodes.length ?? 0} nodes · ${layout?.edges.length ?? 0} edges · ${blastPathCount} blast paths`}
        </span>
      </header>
      <div className="panel-body graph-frame">{renderBody()}</div>
      <ul className="graph-legend">
        <li>
          <span className="legend-swatch legend-swatch--origin" aria-hidden="true" />
          Blast-path origin
        </li>
        <li>
          <span className="legend-swatch legend-swatch--node" aria-hidden="true" />
          Resource
        </li>
        <li>
          <span className="legend-swatch legend-swatch--edge" aria-hidden="true" />
          Reference / containment
        </li>
        <li>
          <span className="legend-swatch legend-swatch--blast" aria-hidden="true" />
          Blast path
        </li>
      </ul>
    </section>
  );
}