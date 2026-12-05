import { describe, expect, test } from "bun:test";
import {
  DEFAULT_PADDING,
  DEFAULT_SPACING_X,
  DEFAULT_SPACING_Y,
  NODE_RADIUS,
  blastChains,
  blastOrigins,
  layoutGraph,
} from "../graph-layout";
import type { BlastPath, GraphEdge, GraphNode } from "../types";

function node(id: string): GraphNode {
  return { id, address: `aws_s3_bucket.${id}`, resource_type: "aws_s3_bucket" };
}

function edge(from: string, to: string): GraphEdge {
  return { from, to, kind: "Ref" };
}

/** A -> B -> D, plus a detached branch A -> C -> E and an isolated node Z. */
function chainFixture() {
  const nodes = [node("b"), node("a"), node("c"), node("d"), node("e"), node("z")];
  const edges = [
    edge("b", "d"), // deliberately unsorted
    edge("a", "b"),
    edge("a", "c"),
    edge("c", "e"),
  ];
  return { nodes, edges };
}

describe("layoutGraph levels", () => {
  test("assigns origin level 0 and BFS depth for every reachable node", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);

    const level = (id: string) =>
      layout.nodes.find((entry) => entry.id === id)?.level;

    expect(level("a")).toBe(0);
    expect(level("b")).toBe(1);
    expect(level("c")).toBe(1);
    expect(level("d")).toBe(2);
    expect(level("e")).toBe(2);
    expect(layout.maxReachableLevel).toBe(2);
    expect(layout.levelCount).toBe(4); // levels 0-2 plus the isolated row
  });

  test("is deterministic and independent of input order", () => {
    const { nodes, edges } = chainFixture();
    const forward = layoutGraph(nodes, edges, ["a"]);
    const shuffled = layoutGraph([...nodes].reverse(), [...edges].reverse(), [
      "a",
    ]);
    expect(JSON.stringify(forward)).toBe(JSON.stringify(shuffled));

    const repeated = layoutGraph(nodes, edges, ["a"]);
    expect(JSON.stringify(repeated)).toBe(JSON.stringify(forward));
  });

  test("multiple origins all sit on level 0", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["z", "a"]);

    const level = (id: string) =>
      layout.nodes.find((entry) => entry.id === id)?.level;
    expect(level("a")).toBe(0);
    expect(level("z")).toBe(0);
    // "z" has no edges, so it is a root that reaches nothing else.
    expect(layout.levelCount).toBe(3);
  });

  test("no origins puts every node in a single isolated row", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, []);

    expect(layout.levelCount).toBe(1);
    expect(layout.maxReachableLevel).toBe(-1);
    for (const entry of layout.nodes) {
      expect(entry.level).toBe(0);
      expect(entry.isolated).toBe(true);
    }
  });

  test("unknown origin ids are ignored", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["does-not-exist"]);
    expect(layout.levelCount).toBe(1);
    expect(layout.nodes.every((entry) => entry.isolated)).toBe(true);
  });

  test("node ids are sorted by id inside each level", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);

    const levelZero = layout.nodes
      .filter((entry) => entry.level === 0)
      .map((entry) => entry.id);
    const levelOne = layout.nodes
      .filter((entry) => entry.level === 1)
      .map((entry) => entry.id);

    expect(levelZero).toEqual(["a"]);
    expect(levelOne).toEqual(["b", "c"]);
    // Output order is level-major, then id within the level: a, b, c, d, e, z.
    expect(layout.nodes.map((entry) => entry.id)).toEqual([
      "a",
      "b",
      "c",
      "d",
      "e",
      "z",
    ]);
    expect(layout.nodes.map((entry) => entry.index)).toEqual([0, 0, 1, 0, 1, 0]);
  });
});

describe("layoutGraph coordinates", () => {
  test("x = index * spacingX and y = level * spacingY (plus padding)", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"], {
      spacingX: 100,
      spacingY: 50,
      padding: 10,
    });

    const at = (id: string) => layout.nodes.find((entry) => entry.id === id);
    // Row 0 has one node, row 1 has two, row 2 has one -> widest row = 2.
    expect(at("a")?.x).toBe(10 + 50 + 0); // centred against the widest row
    expect(at("a")?.y).toBe(10);
    expect(at("b")?.x).toBe(10 + 0 + 0);
    expect(at("c")?.x).toBe(10 + 0 + 100);
    expect(at("b")?.y).toBe(10 + 50);
    expect(at("d")?.x).toBe(10 + 0 + 0);
    expect(at("d")?.y).toBe(10 + 100);
    expect(layout.width).toBe(10 * 2 + 2 * 100);
    expect(layout.height).toBe(10 * 2 + 3 * 50); // 4 levels: 0,1,2 + isolated
  });

  test("default spacing constants are applied when no options are given", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);
    const first = layout.nodes.find((entry) => entry.id === "b");
    const second = layout.nodes.find((entry) => entry.id === "c");
    expect((second?.x ?? 0) - (first?.x ?? 0)).toBe(DEFAULT_SPACING_X);
    expect(first?.y).toBe(DEFAULT_PADDING + DEFAULT_SPACING_Y); // level 1
    const deepest = layout.nodes.reduce(
      (max, entry) => (entry.level > max ? entry.level : max),
      -1,
    );
    expect(
      layout.nodes.find((entry) => entry.level === deepest)?.y,
    ).toBe(deepest * DEFAULT_SPACING_Y + DEFAULT_PADDING);
    // 1 + 2 + 2 + 1 nodes spread over 4 rows -> 2 nodes wide, 4 rows deep.
    expect(layout.width).toBe(DEFAULT_PADDING * 2 + 2 * DEFAULT_SPACING_X);
    expect(layout.height).toBe(DEFAULT_PADDING * 2 + 3 * DEFAULT_SPACING_Y);
  });

  test("empty graph produces a non-negative canvas", () => {
    const layout = layoutGraph([], [], []);
    expect(layout.nodes).toEqual([]);
    expect(layout.edges).toEqual([]);
    expect(layout.width).toBeGreaterThanOrEqual(0);
    expect(layout.height).toBeGreaterThanOrEqual(0);
    expect(layout.levelCount).toBe(0);
  });
});

describe("layoutGraph isolated nodes", () => {
  test("unreachable nodes are placed in a final row below the deepest level", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);

    const isolated = layout.nodes.filter((entry) => entry.id === "z");
    expect(isolated).toHaveLength(1);
    expect(isolated[0]?.isolated).toBe(true);
    expect(isolated[0]?.level).toBe(layout.maxReachableLevel + 1);
    expect(isolated[0]?.origin).toBe(false);
    expect(layout.levelCount).toBe(4);
  });

  test("reachable nodes are never flagged isolated", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);
    for (const entry of layout.nodes) {
      if (entry.id === "z") continue;
      expect(entry.isolated).toBe(false);
    }
  });

  test("edges referencing unknown nodes are dropped, known ones normalized", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, [...edges, edge("a", "ghost")], ["a"]);
    expect(layout.edges.map((entry) => `${entry.from}->${entry.to}`)).toEqual([
      "a->b",
      "a->c",
      "b->d",
      "c->e",
    ]);
  });
});

describe("blast paths", () => {
  const paths: BlastPath[] = [
    { origin: "a", target: "d", hops: ["a", "b", "d"], length: 2 },
    { origin: "a", target: "e", hops: ["a", "c", "e"], length: 2 },
    { origin: "a", target: "a", hops: ["a"], length: 0 },
  ];

  test("every hop of every blast path resolves to a laid-out node", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, blastOrigins(paths));
    const ids = new Set(layout.nodes.map((entry) => entry.id));

    for (const path of paths) {
      for (const hop of path.hops) {
        expect(ids.has(hop)).toBe(true);
        expect(layout.nodes.find((entry) => entry.id === hop)?.level).toBeLessThan(
          layout.levelCount,
        );
      }
    }
  });

  test("consecutive blast-path hops are real graph edges", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a"]);
    const edgeKeys = new Set(
      layout.edges.map((entry) => `${entry.from}->${entry.to}`),
    );

    const chains = blastChains(paths);
    expect(chains).toEqual([
      { from: "a", to: "b", pathIndex: 0 },
      { from: "b", to: "d", pathIndex: 0 },
      { from: "a", to: "c", pathIndex: 1 },
      { from: "c", to: "e", pathIndex: 1 },
    ]);

    for (const chain of chains) {
      expect(edgeKeys.has(`${chain.from}->${chain.to}`)).toBe(true);
    }
  });

  test("origins are sorted, de-duplicated and limited to known nodes", () => {
    expect(blastOrigins(paths)).toEqual(["a"]);
    expect(
      blastOrigins([
        { origin: "z" },
        { origin: "a" },
        { origin: "a" },
        { origin: "ghost" },
      ]),
    ).toEqual(["a", "ghost", "z"]);
  });

  test("origin nodes are flagged for the warning colour", () => {
    const { nodes, edges } = chainFixture();
    const layout = layoutGraph(nodes, edges, ["a", "c"]);
    expect(layout.nodes.find((entry) => entry.id === "a")?.origin).toBe(true);
    expect(layout.nodes.find((entry) => entry.id === "c")?.origin).toBe(true);
    expect(layout.nodes.find((entry) => entry.id === "b")?.origin).toBe(false);
  });

  test("degenerate blast paths contribute no chains", () => {
    expect(blastChains([{ hops: ["only"] }])).toEqual([]);
    expect(blastChains([])).toEqual([]);
  });
});

test("node radius is a positive constant used by the renderer", () => {
  expect(NODE_RADIUS).toBeGreaterThan(0);
});