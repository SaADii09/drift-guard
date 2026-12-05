/**
 * Attack-Path Graph spec.
 *
 * The bundled TerraGoat-equivalent fixture set contains only *standalone*
 * resources (every cross-resource reference in it is dangling — the release
 * scanner reports `12 nodes / 0 edges / 0 blast paths` for it), so the graph
 * deterministically renders 12 nodes, all of them isolated. The spec asserts
 * that real shape; the origin / blast-path *styling* contract is asserted via
 * the legend swatches (`.graph-node--origin` and `.graph-edge--blast` classes
 * exist in `app/globals.css`, but no fixture node can trigger them without a
 * resolvable reference, so they cannot be exercised end-to-end here).
 *
 * Screenshot: `docs/screenshots/attack-graph.png` — the Attack-Path Graph
 * panel element.
 */

import { expect, test } from "@playwright/test";
import { EXPECTED_GRAPH_NODES, panel, screenshotPath } from "./support";

test("attack-path graph renders the bundled fixture resources", async ({ page }) => {
  await page.goto("/");

  const graph = panel(page, "Attack-Path Graph");

  // The SVG only appears once the scanner graph payload has been applied.
  const svg = graph.locator("svg.graph-svg");
  await expect(svg).toBeVisible();
  await expect(svg).toHaveAttribute(
    "aria-label",
    `Resource graph with ${EXPECTED_GRAPH_NODES} nodes and 0 edges`,
  );

  // One rendered node <g> per scanner graph node.
  const nodes = graph.locator("g.graph-node");
  await expect(nodes).toHaveCount(EXPECTED_GRAPH_NODES);
  await expect(nodes.first().locator("circle")).toBeVisible();
  await expect(nodes.first().locator("title")).toContainText("aws_");

  // Panel meta reflects the real graph payload.
  await expect(graph.locator(".panel-meta")).toHaveText(
    `${EXPECTED_GRAPH_NODES} nodes · 0 edges · 0 blast paths`,
  );

  // Standalone resources: every node is isolated (no origin reaches it).
  await expect(graph.locator("g.graph-node--isolated")).toHaveCount(
    EXPECTED_GRAPH_NODES,
  );

  // Origin / blast-path styling contract: the legend swatches that colour
  // `.graph-node--origin` and `.graph-edge--blast` are rendered.
  await expect(graph.locator(".legend-swatch--origin")).toBeVisible();
  await expect(graph.locator(".legend-swatch--blast")).toBeVisible();
  await expect(graph.getByText("Blast-path origin")).toBeVisible();

  await graph.screenshot({ path: screenshotPath("attack-graph.png") });
});