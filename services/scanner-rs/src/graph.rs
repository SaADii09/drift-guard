//! Resource adjacency graph and shortest blast-radius path computation.
//!
//! Hand-rolled BFS — no `petgraph`. [`build_graph`] turns parsed Terraform
//! resource blocks plus security findings into a deterministic [`GraphData`]:
//! one node per resource, [`EdgeKind::Ref`] edges for explicit cross-resource
//! references, and [`EdgeKind::Containment`] edges tying VPC members to their
//! VPC. [`shortest_blast_paths`] recomputes shortest blast-radius paths over
//! a finished graph for the origins recorded in it.
//!
//! # Reference resolution
//!
//! Attribute values under the known reference keys ([`REF_KEYS`]) are resolved
//! to graph nodes with these rules, in order:
//!
//! 1. **Alias lookup.** A value such as `aws_security_group.web.id`,
//!    `aws_iam_instance_profile.prof.name` or `aws_iam_policy.p.arn` matches
//!    the node `aws_security_group.web`, `aws_iam_instance_profile.prof` or
//!    `aws_iam_policy.p` respectively: the alias map maps every node address,
//!    plus the `.id`, `.name` and `.arn` suffixes of it, to the node id. A
//!    single surrounding `${...}` interpolation wrapper is unwrapped first.
//! 2. **ARN name match.** A value starting with `arn:` is matched by its
//!    trailing resource name (the last `/`-separated segment, else the last
//!    `:`-separated segment) against node names (the last dot-segment of an
//!    address). When the ARN carries a resource-type segment (e.g.
//!    `...:policy/MyPolicy`), nodes of the corresponding Terraform type (e.g.
//!    `aws_iam_policy`) are preferred; otherwise any node whose name matches
//!    wins (the smallest address, for determinism).
//! 3. **Dangling.** Anything else (e.g. `sg-123`, `vpc-abc123`) resolves to
//!    nothing: no edge is created and no error is raised.
//!
//! `vpc_id` is deliberately absent from [`REF_KEYS`]: it produces
//! [`EdgeKind::Containment`] edges from the resolved `aws_vpc` node to each
//! member and no [`EdgeKind::Ref`] edge. If the value does not resolve to an
//! `aws_vpc` node, the containment edge is omitted (dangling, not an error).
//!
//! # Blast propagation
//!
//! Edges are treated as usable in both directions: blast radius propagates
//! through a relationship regardless of which endpoint declared the
//! reference, so BFS walks the union of outgoing and incoming edges.
//!
//! For each origin the BFS records *all* shortest predecessors; every
//! equal-length shortest path to a target is reconstructed and emitted, so a
//! diamond (origin → B → C and origin → D → C) yields both paths. Self paths
//! (origin → origin) are omitted, as are unreachable targets.
//!
//! # Determinism
//!
//! Iteration-order-sensitive collections are avoided or sorted before
//! returning: nodes live in a `BTreeMap` keyed by id, edges in a `BTreeSet`
//! of `(from, to, kind)` tuples, origins in a `BTreeSet`, and the path list
//! is sorted by `(origin, target, length, hops)`. Attribute maps (`HashMap`)
//! are only ever accessed by key, never iterated.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::hcl::{AttributeValue, ResourceBlock};
use crate::model::{BlastPath, Edge, EdgeKind, Finding, GraphData, Node, ResourceAddress};

/// Rule IDs whose findings mark a resource as a blast-radius origin
/// (public S3/RDS, `0.0.0.0/0` ingress/egress exposure, wildcard IAM).
pub const EXPOSURE_RULE_IDS: &[&str] = &[
    "DG001", "DG002", "DG003", "DG004", "DG005", "DG010", "DG012", "DG016", "DG018",
];

/// Attribute keys scanned for explicit cross-resource references, producing
/// [`EdgeKind::Ref`] edges from the referencing resource to the resolved
/// target. `vpc_id` is intentionally absent — see [`VPC_KEY`].
const REF_KEYS: &[&str] = &[
    "security_group_ids",
    "source_security_group_id",
    "destination_security_group_id",
    "subnet_id",
    "iam_instance_profile",
    "role_arn",
    "policy_arn",
    "policy",
    "role",
];

/// Attribute key that ties a resource into a VPC: its value resolves to the
/// `aws_vpc` node from which a [`EdgeKind::Containment`] edge is drawn.
const VPC_KEY: &str = "vpc_id";

/// Suffixes appended to node addresses to build the reference alias map.
const ALIAS_SUFFIXES: &[&str] = &["", ".id", ".name", ".arn"];

/// Sort rank of [`EdgeKind::Ref`] in the edge set (Ref sorts first).
const REF_KIND_RANK: u8 = 0;

/// Sort rank of [`EdgeKind::Containment`] in the edge set.
const CONTAINMENT_KIND_RANK: u8 = 1;

/// Build the resource adjacency graph from parsed Terraform resources and the
/// scan's findings.
///
/// - One [`Node`] per [`ResourceBlock`], with `id` = the address string and
///   `resource_type` = the block's type; nodes are sorted by `id`.
/// - [`EdgeKind::Ref`] edges from the reference keys in [`REF_KEYS`], resolved
///   per the module-level reference-resolution rules.
/// - [`EdgeKind::Containment`] edges from each resolved `aws_vpc` node to the
///   resources whose `vpc_id` points at it.
/// - Dangling references produce no edge and no error.
///
/// `GraphData.shortest_blast_paths` is fully populated: origins are the nodes
/// whose address appears in a finding whose rule id is in
/// [`EXPOSURE_RULE_IDS`], computed with [`shortest_blast_paths`] semantics.
pub fn build_graph(resources: &[ResourceBlock], findings: &[Finding]) -> GraphData {
    // One node per resource, keyed by address so duplicates collapse and
    // iteration is sorted by id.
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    for block in resources {
        let id = block.address.as_ref().to_string();
        let resource_type = block.resource_type.clone();
        nodes.entry(id.clone()).or_insert_with(|| Node {
            id: id.clone(),
            address: ResourceAddress::from(id),
            resource_type,
        });
    }

    // Alias map: every node address plus its `.id` / `.name` / `.arn` forms
    // resolve back to the node id.
    let mut aliases: HashMap<String, String> = HashMap::new();
    for id in nodes.keys() {
        for suffix in ALIAS_SUFFIXES {
            aliases.insert(format!("{id}{suffix}"), id.clone());
        }
    }

    // Edges, deduplicated and ordered by (from, to, kind) via the set.
    let mut edge_set: BTreeSet<(String, String, u8)> = BTreeSet::new();
    for block in resources {
        let from = block.address.as_ref().to_string();
        for key in REF_KEYS {
            let Some(value) = block.attributes.get(*key) else {
                continue;
            };
            for raw in string_leaves(value) {
                if let Some(to) = resolve_reference(&raw, &aliases, &nodes) {
                    if to != from {
                        edge_set.insert((from.clone(), to, REF_KIND_RANK));
                    }
                }
            }
        }

        // `vpc_id` is containment-only: edge from the VPC node to the member.
        let Some(vpc_value) = block.attributes.get(VPC_KEY) else {
            continue;
        };
        for raw in string_leaves(vpc_value) {
            if let Some(vpc_node) = resolve_reference(&raw, &aliases, &nodes) {
                if vpc_node != from && is_vpc_node(&vpc_node, &nodes) {
                    edge_set.insert((vpc_node, from.clone(), CONTAINMENT_KIND_RANK));
                }
            }
        }
    }

    let edges: Vec<Edge> = edge_set
        .into_iter()
        .map(|(from, to, rank)| Edge {
            from,
            to,
            kind: if rank == REF_KIND_RANK {
                EdgeKind::Ref
            } else {
                EdgeKind::Containment
            },
        })
        .collect();

    // Blast origins: nodes addressed by an exposure-rule finding.
    let origins: BTreeSet<String> = findings
        .iter()
        .filter(|finding| EXPOSURE_RULE_IDS.contains(&finding.rule_id.as_str()))
        .map(|finding| finding.resource.clone())
        .filter(|resource| nodes.contains_key(resource))
        .collect();

    let node_list: Vec<Node> = nodes.values().cloned().collect();
    let shortest_blast_paths = compute_blast_paths(&node_list, &edges, &origins);

    GraphData {
        nodes: node_list,
        edges,
        shortest_blast_paths,
    }
}

/// Flatten the candidate reference strings out of an attribute value: plain
/// strings and opaque expressions, recursing through lists. Numbers, bools
/// and maps contribute nothing.
fn string_leaves(value: &AttributeValue) -> Vec<String> {
    match value {
        AttributeValue::String(s) | AttributeValue::Opaque(s) => vec![s.clone()],
        AttributeValue::List(items) => items.iter().flat_map(string_leaves).collect(),
        _ => Vec::new(),
    }
}

/// Resolve one reference string to a node id, per the module-level
/// resolution rules (alias lookup, then ARN name match).
fn resolve_reference(
    raw: &str,
    aliases: &HashMap<String, String>,
    nodes: &BTreeMap<String, Node>,
) -> Option<String> {
    let value = unwrap_interpolation(raw.trim());
    if let Some(id) = aliases.get(value) {
        return Some(id.clone());
    }
    if value.starts_with("arn:") {
        return resolve_arn(value, nodes);
    }
    None
}

/// Strip a single surrounding `${...}` interpolation wrapper, if present.
fn unwrap_interpolation(value: &str) -> &str {
    value
        .strip_prefix("${")
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(value)
}

/// Resolve an ARN by its trailing resource name. The ARN's resource-type
/// segment (`policy`, `role`, ...) narrows the candidate Terraform types
/// first; otherwise any node whose name matches wins.
fn resolve_arn(arn: &str, nodes: &BTreeMap<String, Node>) -> Option<String> {
    let resource_part = arn.splitn(6, ':').nth(5)?;
    let (arn_type, name) = match resource_part.split_once('/') {
        Some((kind, name)) => (Some(kind), name),
        None => (None, resource_part),
    };
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    if let Some(types) = arn_type.and_then(arn_type_to_tf_types) {
        // BTreeMap iteration is address-sorted, so the match is deterministic.
        for (id, node) in nodes {
            if types.contains(&node.resource_type.as_str()) && node_name(id) == name {
                return Some(id.clone());
            }
        }
    }
    for id in nodes.keys() {
        if node_name(id) == name {
            return Some(id.clone());
        }
    }
    None
}

/// Terraform resource types corresponding to an ARN resource-type segment.
fn arn_type_to_tf_types(arn_type: &str) -> Option<&'static [&'static str]> {
    match arn_type {
        "policy" => Some(&["aws_iam_policy"]),
        "role" => Some(&["aws_iam_role"]),
        "instance-profile" => Some(&["aws_iam_instance_profile"]),
        "user" => Some(&["aws_iam_user"]),
        "group" => Some(&["aws_iam_group"]),
        _ => None,
    }
}

/// Resource name of an address: the last dot-segment (`a.b.c` → `c`).
fn node_name(address: &str) -> &str {
    address.rsplit_once('.').map_or(address, |(_, name)| name)
}

/// Whether `node_id` refers to an `aws_vpc` resource node.
fn is_vpc_node(node_id: &str, nodes: &BTreeMap<String, Node>) -> bool {
    nodes
        .get(node_id)
        .is_some_and(|node| node.resource_type == "aws_vpc")
}

/// Multi-predecessor BFS from every origin over the bidirectional adjacency,
/// reconstructing all shortest paths and sorting them by
/// `(origin, target, length, hops)`.
fn compute_blast_paths(
    nodes: &[Node],
    edges: &[Edge],
    origins: &BTreeSet<String>,
) -> Vec<BlastPath> {
    let node_ids: BTreeSet<&str> = nodes.iter().map(|node| node.id.as_str()).collect();

    // Blast propagation is bidirectional: walk outgoing and incoming edges.
    let mut adjacency: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for edge in edges {
        adjacency
            .entry(edge.from.as_str())
            .or_default()
            .insert(edge.to.as_str());
        adjacency
            .entry(edge.to.as_str())
            .or_default()
            .insert(edge.from.as_str());
    }

    let mut paths: Vec<BlastPath> = Vec::new();
    for origin in origins {
        if !node_ids.contains(origin.as_str()) {
            continue;
        }
        let origin = origin.as_str();

        // BFS records every shortest predecessor so that all equal-length
        // shortest paths can be reconstructed below.
        let mut dist: HashMap<&str, usize> = HashMap::new();
        let mut preds: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        dist.insert(origin, 0);
        queue.push_back(origin);
        while let Some(current) = queue.pop_front() {
            let Some(&distance) = dist.get(current) else {
                continue;
            };
            let Some(neighbors) = adjacency.get(current) else {
                continue;
            };
            for &next in neighbors {
                let next_distance = distance + 1;
                match dist.get(next) {
                    None => {
                        dist.insert(next, next_distance);
                        preds.entry(next).or_default().insert(current);
                        queue.push_back(next);
                    }
                    Some(&seen) if seen == next_distance => {
                        preds.entry(next).or_default().insert(current);
                    }
                    Some(_) => {}
                }
            }
        }

        // Reconstruct and emit every shortest path per reachable target;
        // self paths (target == origin) and unreachable targets are omitted.
        for &target in &node_ids {
            if target == origin || !dist.contains_key(target) {
                continue;
            }
            let mut reversed: Vec<&str> = Vec::new();
            let mut found: Vec<Vec<String>> = Vec::new();
            reconstruct(target, origin, &preds, &mut reversed, &mut found);
            for hops in found {
                let length = hops.len() - 1;
                paths.push(BlastPath {
                    origin: origin.to_string(),
                    target: target.to_string(),
                    hops,
                    length,
                });
            }
        }
    }

    paths.sort_by(|a, b| {
        a.origin
            .cmp(&b.origin)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.length.cmp(&b.length))
            .then_with(|| a.hops.cmp(&b.hops))
    });
    paths.dedup();
    paths
}

/// Depth-first backtracking from `current` (walking towards `origin` through
/// the shortest-predecessor sets), pushing each complete origin→target chain
/// onto `out` in forward hop order. Predecessor sets are `BTreeSet`s, so the
/// reconstruction order is deterministic.
fn reconstruct<'a>(
    current: &'a str,
    origin: &str,
    preds: &HashMap<&'a str, BTreeSet<&'a str>>,
    reversed: &mut Vec<&'a str>,
    out: &mut Vec<Vec<String>>,
) {
    reversed.push(current);
    if current == origin {
        out.push(
            reversed
                .iter()
                .rev()
                .map(|hop| (*hop).to_string())
                .collect(),
        );
    } else if let Some(parents) = preds.get(current) {
        for &parent in parents {
            reconstruct(parent, origin, preds, reversed, out);
        }
    }
    reversed.pop();
}

/// Compute shortest blast-radius paths for a finished graph.
///
/// Blast origins are the nodes whose address appears in a finding whose rule
/// id is one of [`EXPOSURE_RULE_IDS`]. Because this function receives only the
/// finished [`GraphData`], it reads the origin set from
/// `graph.shortest_blast_paths` — the field [`build_graph`] populated from the
/// findings — and recomputes the paths from `nodes` + `edges`. For any graph
/// produced by [`build_graph`], the recomputation reproduces the stored paths
/// exactly.
///
/// Every equal-length shortest path per `(origin, target)` is emitted, sorted
/// by `(origin, target, length, hops)`. Self paths and unreachable targets are
/// omitted.
pub fn shortest_blast_paths(graph: &GraphData) -> Vec<BlastPath> {
    // Origins were recorded by `build_graph` from the exposure findings; the
    // recomputation below reproduces the stored paths from nodes + edges.
    let origins: BTreeSet<String> = graph
        .shortest_blast_paths
        .iter()
        .map(|path| path.origin.clone())
        .collect();
    compute_blast_paths(&graph.nodes, &graph.edges, &origins)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcl::parse_hcl;
    use crate::model::Severity;

    /// Parse a fixture into resource blocks.
    fn parse(input: &str) -> Vec<ResourceBlock> {
        parse_hcl(input, "main.tf")
            .expect("fixture must parse")
            .resources
    }

    /// A synthetic finding anchored to a resource address.
    fn finding(rule_id: &str, resource: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            severity: Severity::High,
            message: format!("{rule_id} on {resource}"),
            resource: resource.to_string(),
            file: Some("main.tf".to_string()),
            line: Some(1),
            remediation: "remediate".to_string(),
        }
    }

    /// Build a `BlastPath` from its hop list.
    fn blast(origin: &str, hops: &[&str]) -> BlastPath {
        BlastPath {
            origin: origin.to_string(),
            target: hops[hops.len() - 1].to_string(),
            hops: hops.iter().map(|hop| (*hop).to_string()).collect(),
            length: hops.len() - 1,
        }
    }

    #[test]
    fn node_created_per_resource() {
        let mut resources = parse(
            r#"
resource "aws_s3_bucket" "z" {
  bucket = "z"
}

resource "aws_instance" "a" {
  ami = "ami-1"
}

resource "aws_vpc" "main" {}
"#,
        );
        resources.reverse(); // feed out of id order to prove build_graph sorts

        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.nodes.len(), 3, "one node per resource");

        let ids: Vec<&str> = graph.nodes.iter().map(|node| node.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["aws_instance.a", "aws_s3_bucket.z", "aws_vpc.main"],
            "nodes sorted by id"
        );

        let vpc = &graph.nodes[2];
        assert_eq!(vpc.id, "aws_vpc.main");
        assert_eq!(vpc.address.as_ref(), "aws_vpc.main");
        assert_eq!(vpc.resource_type, "aws_vpc");
    }

    #[test]
    fn edge_sg_ref() {
        let resources = parse(
            r#"
resource "aws_instance" "app" {
  ami                = "ami-1"
  security_group_ids = ["sg-123", "aws_security_group.web.id"]
}

resource "aws_security_group" "web" {}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(
            graph.edges.len(),
            1,
            "'sg-123' is dangling and must not create an edge: {:?}",
            graph.edges
        );
        assert_eq!(graph.edges[0].from, "aws_instance.app");
        assert_eq!(graph.edges[0].to, "aws_security_group.web");
        assert_eq!(graph.edges[0].kind, EdgeKind::Ref);
    }

    #[test]
    fn edge_subnet_ref() {
        let resources = parse(
            r#"
resource "aws_instance" "app" {
  ami       = "ami-1"
  subnet_id = "aws_subnet.public.id"
}

resource "aws_subnet" "public" {
  cidr_block = "10.0.1.0/24"
}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].from, "aws_instance.app");
        assert_eq!(graph.edges[0].to, "aws_subnet.public");
        assert_eq!(graph.edges[0].kind, EdgeKind::Ref);
    }

    #[test]
    fn edge_iam_instance_profile() {
        let resources = parse(
            r#"
resource "aws_instance" "app" {
  ami                  = "ami-1"
  iam_instance_profile = "aws_iam_instance_profile.prof.name"
}

resource "aws_iam_instance_profile" "prof" {}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].from, "aws_instance.app");
        assert_eq!(graph.edges[0].to, "aws_iam_instance_profile.prof");
        assert_eq!(graph.edges[0].kind, EdgeKind::Ref);
    }

    #[test]
    fn edge_vpc_containment() {
        let resources = parse(
            r#"
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "a" {
  vpc_id = "aws_vpc.main.id"
}

resource "aws_instance" "app" {
  vpc_id = "aws_vpc.main.id"
}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.edges.len(), 2, "containment only, no Ref edges");
        for edge in &graph.edges {
            assert_eq!(edge.kind, EdgeKind::Containment);
            assert_eq!(edge.from, "aws_vpc.main");
        }
        let tos: Vec<&str> = graph.edges.iter().map(|edge| edge.to.as_str()).collect();
        assert_eq!(tos, vec!["aws_instance.app", "aws_subnet.a"]);
    }

    #[test]
    fn edge_arn_string_match() {
        let resources = parse(
            r#"
resource "aws_iam_role_policy" "attach" {
  policy = "arn:aws:iam::123456789012:policy/MyPolicy"
}

resource "aws_iam_policy" "MyPolicy" {}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.edges.len(), 1);
        assert_eq!(graph.edges[0].from, "aws_iam_role_policy.attach");
        assert_eq!(graph.edges[0].to, "aws_iam_policy.MyPolicy");
        assert_eq!(graph.edges[0].kind, EdgeKind::Ref);
    }

    #[test]
    fn dangling_refs_omitted_not_errors() {
        let resources = parse(
            r#"
resource "aws_instance" "app" {
  subnet_id = "aws_subnet.ghost.id"
  role_arn  = "arn:aws:iam::123456789012:role/Nobody"
}
"#,
        );
        let graph = build_graph(&resources, &[]);
        assert_eq!(graph.nodes.len(), 1);
        assert!(
            graph.edges.is_empty(),
            "dangling references are omitted, not errors: {:?}",
            graph.edges
        );
    }

    #[test]
    fn blast_origin_from_exposure_findings() {
        assert!(EXPOSURE_RULE_IDS.contains(&"DG001"));
        assert!(!EXPOSURE_RULE_IDS.contains(&"DG017"));

        // The graph layer is attribute-key driven, so the subnet_id wiring is
        // what gives both buckets an edge; only the exposure finding on `b`
        // may make it an origin.
        let resources = parse(
            r#"
resource "aws_s3_bucket" "b" {
  bucket    = "b"
  subnet_id = "aws_subnet.net.id"
}

resource "aws_s3_bucket" "c" {
  bucket    = "c"
  subnet_id = "aws_subnet.net.id"
}

resource "aws_subnet" "net" {}
"#,
        );
        let findings = vec![
            finding("DG001", "aws_s3_bucket.b"),
            finding("DG017", "aws_s3_bucket.c"),
        ];
        let graph = build_graph(&resources, &findings);

        let origins: BTreeSet<&str> = graph
            .shortest_blast_paths
            .iter()
            .map(|path| path.origin.as_str())
            .collect();
        assert_eq!(
            origins,
            BTreeSet::from(["aws_s3_bucket.b"]),
            "DG017 is not an exposure rule and must not create an origin"
        );
        assert!(
            graph
                .shortest_blast_paths
                .iter()
                .any(|path| path.target == "aws_subnet.net"),
            "origin b must actually propagate for this test to be meaningful"
        );
    }

    #[test]
    fn shortest_blast_paths_bfs() {
        let resources = parse(
            r#"
resource "aws_instance" "a" {
  ami                = "ami-1"
  security_group_ids = ["aws_security_group.b.id", "aws_security_group.d.id"]
}

resource "aws_security_group" "b" {
  security_group_ids = ["aws_security_group.c.id"]
}

resource "aws_security_group" "c" {}

resource "aws_security_group" "d" {
  security_group_ids = ["aws_security_group.c.id"]
}

resource "aws_instance" "e" {
  ami = "ami-2"
}
"#,
        );
        let findings = vec![finding("DG003", "aws_instance.a")];
        let graph = build_graph(&resources, &findings);

        let paths = shortest_blast_paths(&graph);
        assert_eq!(
            graph.shortest_blast_paths, paths,
            "build_graph must store exactly what shortest_blast_paths recomputes"
        );

        let expected = vec![
            blast(
                "aws_instance.a",
                &["aws_instance.a", "aws_security_group.b"],
            ),
            blast(
                "aws_instance.a",
                &[
                    "aws_instance.a",
                    "aws_security_group.b",
                    "aws_security_group.c",
                ],
            ),
            blast(
                "aws_instance.a",
                &[
                    "aws_instance.a",
                    "aws_security_group.d",
                    "aws_security_group.c",
                ],
            ),
            blast(
                "aws_instance.a",
                &["aws_instance.a", "aws_security_group.d"],
            ),
        ];
        assert_eq!(paths, expected, "both equal-length paths to c, sorted");

        // The isolated node e is never an origin nor on any path.
        assert!(paths
            .iter()
            .all(|path| !path.hops.contains(&"aws_instance.e".to_string())));
    }

    #[test]
    fn shortest_blast_paths_unreachable_omitted() {
        let resources = parse(
            r#"
resource "aws_instance" "lonely" {
  ami = "ami-3"
}
"#,
        );
        let findings = vec![finding("DG002", "aws_instance.lonely")];
        let graph = build_graph(&resources, &findings);
        assert!(
            graph.shortest_blast_paths.is_empty(),
            "an isolated origin reaches nothing: {:?}",
            graph.shortest_blast_paths
        );
        assert!(shortest_blast_paths(&graph).is_empty());
    }

    #[test]
    fn deterministic_sorted_output() {
        let input = r#"
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "public" {
  cidr_block = "10.0.1.0/24"
  vpc_id     = "aws_vpc.main.id"
}

resource "aws_instance" "app" {
  ami                = "ami-1"
  subnet_id          = "aws_subnet.public.id"
  security_group_ids = ["aws_security_group.web.id"]
}

resource "aws_security_group" "web" {}

resource "aws_iam_policy" "MyPolicy" {}

resource "aws_iam_role_policy" "attach" {
  policy = "arn:aws:iam::123456789012:policy/MyPolicy"
}
"#;
        let findings = vec![
            finding("DG001", "aws_instance.app"),
            finding("DG003", "aws_security_group.web"),
        ];

        let first = build_graph(&parse(input), &findings);
        let second = build_graph(&parse(input), &findings);
        assert_eq!(
            first, second,
            "two fresh parses of the same input must yield identical GraphData"
        );

        let mut reversed = parse(input);
        reversed.reverse();
        assert_eq!(
            first,
            build_graph(&reversed, &findings),
            "resource order must not affect the graph"
        );

        // Nodes sorted by id.
        let ids: Vec<&str> = first.nodes.iter().map(|node| node.id.as_str()).collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort_unstable();
        assert_eq!(ids, sorted_ids);

        // Edges sorted by (from, to, kind).
        let rank = |kind: &EdgeKind| match kind {
            EdgeKind::Ref => REF_KIND_RANK,
            EdgeKind::Containment => CONTAINMENT_KIND_RANK,
        };
        let edge_keys: Vec<(&str, &str, u8)> = first
            .edges
            .iter()
            .map(|edge| (edge.from.as_str(), edge.to.as_str(), rank(&edge.kind)))
            .collect();
        let mut sorted_edge_keys = edge_keys.clone();
        sorted_edge_keys.sort_unstable();
        assert_eq!(edge_keys, sorted_edge_keys);

        // Paths sorted by (origin, target, length, hops).
        let path_keys: Vec<(String, String, usize, Vec<String>)> = first
            .shortest_blast_paths
            .iter()
            .map(|path| {
                (
                    path.origin.clone(),
                    path.target.clone(),
                    path.length,
                    path.hops.clone(),
                )
            })
            .collect();
        let mut sorted_path_keys = path_keys.clone();
        sorted_path_keys.sort();
        assert_eq!(path_keys, sorted_path_keys);
    }

    #[test]
    fn empty_resources_empty_graph() {
        let graph = build_graph(&[], &[]);
        assert!(graph.nodes.is_empty());
        assert!(graph.edges.is_empty());
        assert!(graph.shortest_blast_paths.is_empty());
        assert!(shortest_blast_paths(&graph).is_empty());
    }
}
