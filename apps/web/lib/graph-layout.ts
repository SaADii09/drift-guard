/**
 * Deterministic layered (Sugiyama-lite) layout for the attack-path graph.
 *
 * Pure function: same inputs -> byte-identical coordinates. No DOM, no d3.
 *
 * Algorithm:
 * 1. Nodes are stable-sorted by id; edges are normalized to nodes that exist.
 * 2. BFS from the origin node ids assigns each reachable node a level
 *    (`level 0` = origins). Neighbour lists and the BFS queue are sorted by
 *    node id at every step, so the traversal order is deterministic.
 * 3. Nodes that BFS never reaches (no path from any origin) are collected into
 *    a final "isolated" row, one level below the deepest reachable level.
 * 4. Inside a level, nodes keep their id order:
 *    `x = padding + rowOffset + index * spacingX`
 *    `y = padding + level * spacingY`
 *    `rowOffset` centers the row against the widest row, which keeps rows from
 *    drifting left without introducing any ordering dependency.
 */

import type { EdgeKind, GraphEdge, GraphNode } from "./types";

/** Horizontal distance between two nodes in the same level. */
export const DEFAULT_SPACING_X = 190;

/** Vertical distance between two levels. */
export const DEFAULT_SPACING_Y = 120;

/** Breathing room around the whole drawing. */
export const DEFAULT_PADDING = 56;

/** Node radius used by the SVG renderer. */
export const NODE_RADIUS = 20;

export interface LayoutOptions {
  spacingX?: number;
  spacingY?: number;
  padding?: number;
}

export interface LayoutNode {
  id: string;
  address: string;
  resource_type: string;
  /** BFS depth from the origins; isolated nodes sit one row deeper. */
  level: number;
  /** Position of the node inside its level (after the id sort). */
  index: number;
  x: number;
  y: number;
  /** True when no path from any origin reaches this node. */
  isolated: boolean;
  /** True when this node id is a blast-path origin. */
  origin: boolean;
}

export interface LayoutEdge {
  from: string;
  to: string;
  kind: EdgeKind;
}

export interface GraphLayout {
  nodes: LayoutNode[];
  edges: LayoutEdge[];
  width: number;
  height: number;
  /** Number of levels (rows) in the drawing. */
  levelCount: number;
  /** Deepest reachable BFS level, or `-1` when nothing was reachable. */
  maxReachableLevel: number;
}

/** A single highlighted blast-path hop: `hops[i] -> hops[i+1]`. */
export interface BlastChain {
  from: string;
  to: string;
  /** Index of the owning {@link BlastPath}, for colour/label disambiguation. */
  pathIndex: number;
}

/** Consecutive hop pairs of every blast path (skipping degenerate single-hop paths). */
export function blastChains(
  paths: readonly { hops: readonly string[] }[],
): BlastChain[] {
  const chains: BlastChain[] = [];
  paths.forEach((path, pathIndex) => {
    for (let i = 0; i + 1 < path.hops.length; i += 1) {
      chains.push({ from: path.hops[i], to: path.hops[i + 1], pathIndex });
    }
  });
  return chains;
}

/** Sorted, de-duplicated blast-path origin ids. */
export function blastOrigins(
  paths: readonly { origin: string }[],
): string[] {
  return [...new Set(paths.map((path) => path.origin))].sort(compareStrings);
}

function compareStrings(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * Computes a deterministic layered layout for `nodes` / `edges`.
 *
 * @param nodes   graph nodes (any order — sorted internally)
 * @param edges   directed edges (any order — sorted internally)
 * @param origins origin node ids (typically `shortest_blast_paths[].origin`)
 */
export function layoutGraph(
  nodes: readonly GraphNode[],
  edges: readonly GraphEdge[],
  origins: readonly string[] = [],
  options: LayoutOptions = {},
): GraphLayout {
  const spacingX = options.spacingX ?? DEFAULT_SPACING_X;
  const spacingY = options.spacingY ?? DEFAULT_SPACING_Y;
  const padding = options.padding ?? DEFAULT_PADDING;

  const sortedNodes = [...nodes].sort((a, b) => compareStrings(a.id, b.id));
  const knownIds = new Set(sortedNodes.map((node) => node.id));

  const adjacency = new Map<string, string[]>();
  for (const node of sortedNodes) adjacency.set(node.id, []);
  for (const edge of edges) {
    if (!knownIds.has(edge.from) || !knownIds.has(edge.to)) continue;
    adjacency.get(edge.from)?.push(edge.to);
  }
  for (const targets of adjacency.values()) {
    targets.sort(compareStrings);
  }

  const normalizedEdges: LayoutEdge[] = edges
    .filter((edge) => knownIds.has(edge.from) && knownIds.has(edge.to))
    .map((edge) => ({ from: edge.from, to: edge.to, kind: edge.kind }))
    .sort(
      (a, b) =>
        compareStrings(a.from, b.from) ||
        compareStrings(a.to, b.to) ||
        compareStrings(a.kind, b.kind),
    );

  const originSet = new Set(
    [...new Set(origins)].filter((id) => knownIds.has(id)).sort(compareStrings),
  );

  // BFS from the origins. `queue` doubles as the visited set (via levelById).
  const levelById = new Map<string, number>();
  const queue: string[] = [...originSet];
  for (const id of queue) levelById.set(id, 0);

  let cursor = 0;
  while (cursor < queue.length) {
    const current = queue[cursor];
    cursor += 1;
    const nextLevel = (levelById.get(current) ?? 0) + 1;
    for (const next of adjacency.get(current) ?? []) {
      if (levelById.has(next)) continue;
      levelById.set(next, nextLevel);
      queue.push(next);
    }
  }

  let maxReachableLevel = -1;
  for (const level of levelById.values()) {
    if (level > maxReachableLevel) maxReachableLevel = level;
  }
  const isolatedLevel =
    maxReachableLevel === -1 ? 0 : maxReachableLevel + 1;

  // Group ids per level. `sortedNodes` is already id-sorted, so each row keeps
  // the stable "sort by node id" ordering required by the layout contract.
  const rows = new Map<number, string[]>();
  for (const node of sortedNodes) {
    const level = levelById.get(node.id) ?? isolatedLevel;
    const row = rows.get(level);
    if (row) row.push(node.id);
    else rows.set(level, [node.id]);
  }

  const levelCount = rows.size;
  const widestRow = Math.max(0, ...[...rows.values()].map((row) => row.length));

  const byId = new Map(sortedNodes.map((node) => [node.id, node]));
  const layoutNodes: LayoutNode[] = [];
  for (const [level, row] of [...rows.entries()].sort((a, b) => a[0] - b[0])) {
    const rowOffset = ((widestRow - row.length) / 2) * spacingX;
    row.forEach((id, index) => {
      const node = byId.get(id);
      if (!node) return;
      layoutNodes.push({
        id,
        address: node.address,
        resource_type: node.resource_type,
        level,
        index,
        x: padding + rowOffset + index * spacingX,
        y: padding + level * spacingY,
        isolated: !levelById.has(id),
        origin: originSet.has(id),
      });
    });
  }

  const width = padding * 2 + widestRow * spacingX;
  const height = padding * 2 + Math.max(0, levelCount - 1) * spacingY;

  return {
    nodes: layoutNodes,
    edges: normalizedEdges,
    width,
    height,
    levelCount,
    maxReachableLevel,
  };
}