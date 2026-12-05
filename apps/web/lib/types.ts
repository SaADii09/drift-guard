/**
 * TypeScript mirrors of the Rust `driftguard-scanner` JSON contract
 * (`services/scanner-rs/src/model.rs`).
 *
 * Serde serialization notes that these types encode:
 * - `Severity` / `EdgeKind` are unit-variant enums -> serialized as plain strings.
 * - `ResourceAddress(pub String)` is a newtype struct -> serialized as a plain string.
 * - `Option<T>` fields -> `null` when absent.
 */

/** Finding severity, serialized by Rust as `"Critical" | "High" | "Medium" | "Low"`. */
export type Severity = "Critical" | "High" | "Medium" | "Low";

/** Node-relationship kind, serialized by Rust as `"Ref" | "Containment"`. */
export type EdgeKind = "Ref" | "Containment";

/** A single security finding / drift detection result. */
export interface Finding {
  rule_id: string;
  severity: Severity;
  message: string;
  resource: string;
  file: string | null;
  line: number | null;
  remediation: string;
}

/** A node in the resource adjacency graph. */
export interface GraphNode {
  id: string;
  address: string;
  resource_type: string;
}

/** A directed edge connecting two graph nodes. */
export interface GraphEdge {
  from: string;
  to: string;
  kind: EdgeKind;
}

/** A shortest-blast-path chain from an origin resource to a target resource. */
export interface BlastPath {
  origin: string;
  target: string;
  hops: string[];
  length: number;
}

/** The resource dependency graph plus shortest blast-radius paths. */
export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  shortest_blast_paths: BlastPath[];
}

/** The result of a scan: findings plus the resource graph. */
export interface ScanResult {
  findings: Finding[];
  graph: GraphData;
}

/** Severity display order (most severe first). */
export const SEVERITY_ORDER: readonly Severity[] = [
  "Critical",
  "High",
  "Medium",
  "Low",
];

/** Rank used for deterministic severity ordering (lower = more severe). */
export const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

/** Narrows an arbitrary string to a known {@link Severity}, defaulting to `"Low"`. */
export function asSeverity(value: unknown): Severity {
  return value === "Critical" || value === "High" || value === "Medium"
    ? value
    : "Low";
}