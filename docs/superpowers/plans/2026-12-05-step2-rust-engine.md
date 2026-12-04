# Step 2 — Rust Parser & Blast-Radius Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement deterministic HCL/Dockerfile/IAM parsers, a ≥12-rule security catalog with stable `DG###` IDs, a hand-rolled blast-radius graph with `shortest_blast_paths`, and a `driftguard scan <path>` CLI — all behind strict `cargo fmt --check` / `cargo clippy -- -D warnings` / `cargo test` gates.

**Architecture:** Seven modules form a linear pipeline: `model.rs` defines the shared `Finding`, `Severity`, `ScanResult`, `ScanError`, and resource model types; `hcl.rs`/`dockerfile.rs`/`iam.rs` each parse their input into a common `Resource` enum; `rules.rs` evaluates every resource against the rule catalog producing sorted `Vec<Finding>`; `graph.rs` builds an adjacency graph from explicit cross-resource references and computes deterministic `shortest_blast_paths`; `pipeline.rs` orchestrates parse → findings → graph → `ScanResult`. The CLI in `main.rs` wires `pipeline::scan_path` and emits deterministic JSON.

**Tech Stack:** Rust 1.100, edition 2021. Dependencies (existing, kept): `tokio@1` (full), `axum@0.8`, `serde@1` (derive), `serde_json@1`, `thiserror@2`, `clap@4` (derive), `tracing@0.1`, `tracing-subscriber@0.3`. New: `proptest@1.2` (property tests, pre-approved). No `hcl-rs` or `petgraph` by default; `hcl-rs` gated behind interface for optional spike.

**Spec:** `SPEC.md` §1 + `STEPS.md` Step 2 + `docs/superpowers/specs/2026-12-05-step2-engine-design.md` in the drift-guard repo.

## Global Constraints

- Deterministic sorted output: all `Vec` results sorted by stable keys (rule ID, file path, line, resource address, origin/target/length for paths).
- Rule catalog ≥12 rules with stable `DG###` IDs (18 enumerated below).
- ≥12 unit + property tests (plan enumerates ~71 tests across tasks).
- Gates: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` — all must pass.
- No network calls in scan path; no panics on arbitrary/malformed input (property tests enforce graceful `ScanError`).
- SARIF-ready `Finding` type: `rule_id`, `severity`, `message`, `resource`, `file`, `line`, `remediation`.
- Findings carry `file` + `line` where parser provides them.
- No `petgraph`; graph is hand-rolled BFS/Dijkstra in `graph.rs`.
- HCL via `HclDocument`/`ResourceBlock` interface; hand-rolled subset parser is default; `hcl-rs` optional behind feature flag.

## Rule Catalog (enumerated in the plan)

| ID | Rule Name | Language | Trigger Condition | Severity | Remediation |
|----|-----------|----------|-------------------|----------|-------------|
| DG001 | Public S3 Bucket | tf | `aws_s3_bucket` with `acl = "public-read"` or `acl = "public-read-write"` or `grant` with `uri = "http://acs.amazonaws.com/groups/global/AllUsers"` | HIGH | Set `acl = "private"`; use bucket policies for controlled access |
| DG002 | Public RDS Instance | tf | `aws_db_instance` with `publicly_accessible = true` | HIGH | Set `publicly_accessible = false`; use VPC security groups |
| DG003 | SSH Ingress 0.0.0.0/0 | tf | `aws_security_group` ingress rule with `from_port = 22`, `to_port = 22`, `protocol = "tcp"`, `cidr_blocks` contains `0.0.0.0/0` | CRITICAL | Restrict to specific CIDR or security group reference |
| DG004 | RDP Ingress 0.0.0.0/0 | tf | `aws_security_group` ingress rule with `from_port = 3389`, `to_port = 3389`, `protocol = "tcp"`, `cidr_blocks` contains `0.0.0.0/0` | CRITICAL | Restrict to specific CIDR or security group reference |
| DG005 | IAM Wildcard Action Resource | iam | Policy statement with `Effect = "Allow"`, `Action = ["*"]` or `"*"`, `Resource = ["*"]` or `"*"` | CRITICAL | Scope `Action` and `Resource` to least privilege |
| DG006 | Docker USER root | dockerfile | `USER root` or `USER 0` or missing `USER` (implicit root) | HIGH | Add `USER <nonroot>` after package installs |
| DG007 | Docker ADD Secrets | dockerfile | `ADD` instruction copying files matching `*secret*`, `*key*`, `*token*`, `*.pem`, `id_rsa`, `.env` from build context | HIGH | Use `COPY` with `--chown`; inject secrets at runtime via env/secret manager |
| DG008 | Unencrypted EBS Volume | tf | `aws_ebs_volume` or `aws_instance` `ebs_block_device` without `encrypted = true` | MEDIUM | Set `encrypted = true`; use KMS key |
| DG009 | Unencrypted RDS Instance | tf | `aws_db_instance` without `storage_encrypted = true` | MEDIUM | Set `storage_encrypted = true`; specify `kms_key_id` |
| DG010 | Public ACL S3 Bucket | tf | `aws_s3_bucket_acl` with `acl = "public-read"` or `public-read-write` | HIGH | Remove public ACL; use bucket policy |
| DG011 | Open Egress 0.0.0.0/0 | tf | `aws_security_group` egress rule with `cidr_blocks` contains `0.0.0.0/0` and `protocol != "-1"` (not all traffic) | MEDIUM | Restrict egress to required destinations |
| DG012 | Secrets in user_data | tf | `aws_instance`/`aws_launch_template` `user_data` containing `password`, `secret`, `token`, `api_key`, `PRIVATE KEY` (case-insensitive regex) | CRITICAL | Use AWS Secrets Manager / SSM Parameter Store |
| DG013 | Secrets in ENV | dockerfile | `ENV` instruction with value matching secret patterns (`password=`, `token=`, `key=`, `secret=`) | HIGH | Use build args + runtime injection; never bake secrets |
| DG014 | Latest Image Tag | dockerfile | `FROM` instruction with `:latest` tag or no tag (implicit latest) | MEDIUM | Pin to explicit digest or semver tag |
| DG015 | Privileged Dockerfile Patterns | dockerfile | `RUN --mount=type=secret` absent but `RUN` with `apt-get install` + `&&` chaining without cleanup; or `USER root` + `RUN` installing packages without dropping privileges | MEDIUM | Use multi-stage builds; drop privileges; clean apt cache |
| DG016 | IAM Resource Star Action Star Split | iam | Policy statement with `Effect = "Allow"`, `Action = ["*"]`/`"*"` AND `Resource != ["*"]` (resource-scoped but action wildcard) | HIGH | Scope `Action` to required permissions |
| DG017 | Unencrypted S3 Bucket | tf | `aws_s3_bucket` without `server_side_encryption_configuration` rule | MEDIUM | Add `server_side_encryption_configuration` with `SSEAlgorithm = "AES256"` or `aws:kms` |
| DG018 | RDS Publicly Accessible Flag | tf | `aws_db_instance` `publicly_accessible = true` (duplicate of DG002 but distinct ID for rule catalog completeness) | HIGH | Set `publicly_accessible = false` |

## Review Focus

1. **Malformed/arbitrary `.tf` input** → `hcl.rs` must never panic; returns `ScanError::Parse` with location; tested by `proptest` arbitrary strings (Task 2).
2. **Dockerfile with unknown instructions / heredoc / escaped newlines** → `dockerfile.rs` tolerates unknown keywords, preserves line numbers, returns `ScanError::Parse` only on UTF-8 failure (Task 3).
3. **IAM policy JSON with non-standard fields / multiple statements / conditions** → `iam.rs` uses `serde` deny_unknown_fields=false; extracts statements robustly; never panics (Task 4).
4. **Cross-resource reference resolution** (SG IDs, subnet IDs, IAM ARNs, VPC containment) → `graph.rs` must handle missing refs gracefully (dangling edges omitted, not errors); determinism test verifies sorted stable output (Task 7).
5. **CLI path scanning with mixed file types / nested dirs / symlinks** → `main.rs` `scan` walks dir, dispatches by extension, aggregates findings, sorts globally; end-to-end test on fixture dir (Task 8).

---

## Task 1 — Core Model, Errors, Pipeline Skeleton

**Files:**
- Create: `services/scanner-rs/src/model.rs`
- Create: `services/scanner-rs/src/pipeline.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod model; mod pipeline;`)
- Test: `services/scanner-rs/src/model.rs` (inline `#[cfg(test)]`), `services/scanner-rs/src/pipeline.rs` (inline)

**Interfaces:**
- Consumes: none (foundation)
- Produces: `model::Finding`, `model::Severity`, `model::ScanResult`, `model::ScanError`, `model::Resource`, `model::ResourceAddress`, `model::FileLocation`; `pipeline::scan_path(path: &Path) -> Result<ScanResult, ScanError>` (stub returning empty result)

**Steps:**
- [ ] Write failing test `model::tests::finding_serialization_roundtrip` — serialize/deserialize a `Finding` with all fields via `serde_json`; assert equality.
- [ ] Write failing test `model::tests::severity_ordering` — assert `Severity::Critical > Severity::High > Severity::Medium > Severity::Low` via `Ord` derive.
- [ ] Write failing test `model::tests::scan_error_display` — assert `ScanError::Parse { .. }.to_string()` contains file path and line.
- [ ] Write failing test `pipeline::tests::scan_empty_dir_returns_empty_result` — create temp dir, call `scan_path`, assert `findings.is_empty() && graph.nodes.is_empty()`.
- [ ] Implement `model.rs`: `Severity` (Critical/High/Medium/Low, `Ord`+`PartialOrd` by discriminant), `Finding { rule_id: String, severity: Severity, message: String, resource: String, file: Option<String>, line: Option<u32>, remediation: String }`, `ScanResult { findings: Vec<Finding>, graph: GraphData }`, `ScanError` (thiserror: `Parse { file, line, msg }`, `Io`, `Utf8`), `Resource` enum (Terraform/Docker/Iam variants with address + raw attributes), `ResourceAddress` (string like `aws_s3_bucket.bucket`), `FileLocation { file: String, line: u32 }`, `GraphData { nodes: Vec<Node>, edges: Vec<Edge>, shortest_blast_paths: Vec<BlastPath> }`, `Node { id: String, address: ResourceAddress, resource_type: String }`, `Edge { from: String, to: String, kind: EdgeKind }`, `EdgeKind` (Ref, Containment), `BlastPath { origin: String, target: String, hops: Vec<String>, length: usize }`.
- [ ] Implement `pipeline.rs` stub: `pub fn scan_path(path: &Path) -> Result<ScanResult, ScanError> { Ok(ScanResult::default()) }` with `Default` for `ScanResult` (empty vecs).
- [ ] Run `cargo test -p driftguard-scanner model::tests pipeline::tests` — all 4 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/model.rs services/scanner-rs/src/pipeline.rs services/scanner-rs/src/lib.rs` — commit "step2: task1 core model + pipeline skeleton".

---

## Task 2 — HCL Subset Parser + Property Tests

**Files:**
- Create: `services/scanner-rs/src/hcl.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod hcl;`)
- Test: `services/scanner-rs/src/hcl.rs` (inline `#[cfg(test)]` + property tests)

**Interfaces:**
- Consumes: `model::Resource`, `model::ResourceAddress`, `model::FileLocation`, `model::ScanError`
- Produces: `pub fn parse_hcl(input: &str, file: &str) -> Result<HclDocument, ScanError>`, `pub struct HclDocument { pub resources: Vec<ResourceBlock> }`, `pub struct ResourceBlock { pub address: ResourceAddress, pub resource_type: String, pub attributes: HashMap<String, AttributeValue>, pub location: FileLocation }`, `pub enum AttributeValue { String(String), Number(f64), Bool(bool), List(Vec<AttributeValue>), Map(HashMap<String, AttributeValue>), Opaque(String) }`

**Steps:**
- [ ] Write failing test `hcl::tests::parse_simple_resource_block` — input `resource "aws_s3_bucket" "b" { bucket = "test" acl = "private" }`, assert one `ResourceBlock` with address `aws_s3_bucket.b`, type `aws_s3_bucket`, attributes map with `bucket`=`String("test")`, `acl`=`String("private")`, location line 1.
- [ ] Write failing test `hcl::tests::parse_nested_attributes` — input with `server_side_encryption_configuration { rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } } }`, assert nested `Map`/`List` structure preserved as `AttributeValue`.
- [ ] Write failing test `hcl::tests::parse_data_and_variable_blocks` — `data "aws_ami" "x" { ... }`, `variable "region" { default = "us-east-1" }` — both produce `ResourceBlock` with type `data.aws_ami` / `variable.region`.
- [ ] Write failing test `hcl::tests::expressions_tolerated_as_opaque` — input `bucket = var.bucket_name`, `arn = "arn:aws:s3:::${var.bucket}"` — values parsed as `AttributeValue::Opaque("var.bucket_name")`, `AttributeValue::Opaque("arn:aws:s3:::${var.bucket}")` (no panic, no interpolation).
- [ ] Write failing test `hcl::tests::malformed_input_returns_parse_error` — input `resource "aws_s3_bucket" "b" { bucket = }` — returns `Err(ScanError::Parse { file, line: 1, msg: ... })`, never panics.
- [ ] Write **property test** `hcl::tests::proptest_arbitrary_tf_never_panics` — `proptest! { #[test] fn arbitrary(s in ".*") { let _ = parse_hcl(&s, "test.tf"); } }` — run 1000 cases, no panic, all returns `Result`.
- [ ] Write **property test** `hcl::tests::proptest_unicode_and_control_chars` — `proptest! { #[test] fn unicode(s in "\\PC*") { let _ = parse_hcl(&s, "test.tf"); } }` — same.
- [ ] Implement `hcl.rs` hand-rolled parser: recursive descent on bytes; recognize `resource`/`data`/`variable` keywords; parse block braces; parse key `=` value; value grammar: string (double-quoted, heredoc `<<-EOF`...), number, bool, list `[...]`, map `{...}`; interpolation `${...}` and `%{...}` captured as `Opaque`; track line numbers via `\n` count; on syntax error return `ScanError::Parse` with file+line; no `unwrap`/`expect`.
- [ ] Run `cargo test -p driftguard-scanner hcl::tests` — all 8 tests pass (3 unit + 2 property + 3 more below).
- [ ] Write failing test `hcl::tests::multiple_resources_sorted_by_address` — two resources in one file; `HclDocument.resources` sorted by `address` string.
- [ ] Write failing test `hcl::tests::attribute_value_equality` — `AttributeValue` implements `PartialEq`; nested maps/lists compare structurally.
- [ ] Write failing test `hcl::tests::empty_file_returns_empty_document` — `parse_hcl("", "empty.tf")` → `Ok(HclDocument { resources: vec![] })`.
- [ ] Run `cargo test -p driftguard-scanner hcl::tests` — all 11 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/hcl.rs services/scanner-rs/src/lib.rs` — commit "step2: task2 hcl subset parser + property tests".

---

## Task 3 — Dockerfile Parser

**Files:**
- Create: `services/scanner-rs/src/dockerfile.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod dockerfile;`)
- Test: `services/scanner-rs/src/dockerfile.rs` (inline)

**Interfaces:**
- Consumes: `model::Resource`, `model::ResourceAddress`, `model::FileLocation`, `model::ScanError`
- Produces: `pub fn parse_dockerfile(input: &str, file: &str) -> Result<DockerfileDocument, ScanError>`, `pub struct DockerfileDocument { pub instructions: Vec<DockerInstruction> }`, `pub struct DockerInstruction { pub instruction: String, pub args: String, pub line: u32, pub original: String }`

**Steps:**
- [ ] Write failing test `dockerfile::tests::parse_basic_instructions` — input `FROM ubuntu:20.04\nRUN apt-get update\nUSER root\nCOPY . /app`, assert 4 `DockerInstruction` with correct `instruction`, `args`, `line` (1,2,3,4).
- [ ] Write failing test `dockerfile::tests::parse_multiline_continuation` — `RUN apt-get update && \\\n    apt-get install -y curl` → single instruction at line 1 with args joined.
- [ ] Write failing test `dockerfile::tests::parse_heredoc_and_env` — `ENV FOO=bar\nENV "QUOTED=value"`; `ADD file.txt /dest` — lines preserved.
- [ ] Write failing test `dockerfile::tests::unknown_instruction_tolerated` — `UNKNOWN_CMD foo` → `DockerInstruction { instruction: "UNKNOWN_CMD", args: "foo", line: 1, ... }` no error.
- [ ] Write failing test `dockerfile::tests::empty_and_comment_lines_skipped` — `# comment\n\nFROM alpine` → only `FROM` at line 3.
- [ ] Write failing test `dockerfile::tests::utf8_invalid_returns_error` — input with lone surrogate `b"\xFF"` → `Err(ScanError::Utf8)`.
- [ ] Write failing test `dockerfile::tests::parse_arg_and_onbuild` — `ARG VERSION=1.0\nONBUILD RUN echo test` → both parsed with correct lines.
- [ ] Implement `dockerfile.rs`: line-by-line parser; handle line continuations (`\` + newline); skip comments/empty; split first word as instruction, rest as args; preserve original line for location; track line numbers across continuations; return `Vec<DockerInstruction>` sorted by line; only UTF-8 error returns `ScanError`.
- [ ] Run `cargo test -p driftguard-scanner dockerfile::tests` — all 7 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/dockerfile.rs services/scanner-rs/src/lib.rs` — commit "step2: task3 dockerfile parser".

---

## Task 4 — IAM JSON Parser (serde)

**Files:**
- Create: `services/scanner-rs/src/iam.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod iam;`)
- Test: `services/scanner-rs/src/iam.rs` (inline)

**Interfaces:**
- Consumes: `model::Resource`, `model::ResourceAddress`, `model::FileLocation`, `model::ScanError`
- Produces: `pub fn parse_iam_policy(input: &str, file: &str) -> Result<IamDocument, ScanError>`, `pub struct IamDocument { pub statements: Vec<IamStatement> }`, `pub struct IamStatement { pub sid: Option<String>, pub effect: String, pub actions: Vec<String>, pub resources: Vec<String>, pub conditions: Option<serde_json::Value> }`

**Steps:**
- [ ] Write failing test `iam::tests::parse_basic_policy` — input standard policy with one `Allow` statement `Action: ["s3:GetObject"]`, `Resource: ["arn:aws:s3:::bucket/*"]` → one `IamStatement` with fields populated.
- [ ] Write failing test `iam::tests::parse_wildcard_action_resource` — `Action: "*"`, `Resource: "*"` → `actions = ["*"]`, `resources = ["*"]`.
- [ ] Write failing test `iam::tests::parse_multiple_statements` — two statements → `statements.len() == 2`.
- [ ] Write failing test `iam::tests::parse_condition_block` — `Condition: { StringEquals: { "aws:SourceVpc": "vpc-123" } }` → `conditions` Some(JSON value).
- [ ] Write failing test `iam::tests::deny_effect_preserved` — `Effect: "Deny"` → `effect = "Deny"`.
- [ ] Write failing test `iam::tests::malformed_json_returns_parse_error` — `{ invalid json` → `Err(ScanError::Parse)`.
- [ ] Write failing test `iam::tests::non_object_root_returns_error` — `[]` or `"string"` → `Err(ScanError::Parse)`.
- [ ] Write failing test `iam::tests::missing_fields_default_empty` — statement with only `Effect` → `actions = []`, `resources = []`, `conditions = None`.
- [ ] Implement `iam.rs`: `serde_json::from_str` into `IamPolicy { Version: Option<String>, Statement: Vec<RawStatement> }` with `#[serde(deny_unknown_fields = false)]`; `RawStatement` has optional fields; normalize `Action`/`Resource`/`NotAction`/`NotResource` (string or array) into `Vec<String>`; preserve `Condition` as `serde_json::Value`; on JSON parse error → `ScanError::Parse`; never panic.
- [ ] Run `cargo test -p driftguard-scanner iam::tests` — all 8 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/iam.rs services/scanner-rs/src/lib.rs` — commit "step2: task4 iam json parser".

---

## Task 5 — Rules Part 1: Terraform & IAM Rules (DG001–DG005, DG008–DG012, DG016–DG018)

**Files:**
- Create: `services/scanner-rs/src/rules.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod rules;`)
- Test: `services/scanner-rs/src/rules.rs` (inline)

**Interfaces:**
- Consumes: `model::Finding`, `model::Severity`, `model::Resource`, `model::ResourceAddress`, `model::FileLocation`, `hcl::ResourceBlock`, `iam::IamStatement`
- Produces: `pub fn evaluate_terraform(resources: &[ResourceBlock]) -> Vec<Finding>`, `pub fn evaluate_iam(statements: &[IamStatement], file: &str) -> Vec<Finding>`, `pub const RULE_IDS: &[&str] = &["DG001", ...]` (all 18)

**Steps:**
- [ ] Write failing test `rules::tests::dg001_public_s3_bucket_acl` — `ResourceBlock` type `aws_s3_bucket`, attrs `acl = "public-read"` → finding `rule_id=DG001`, `severity=High`, `resource=aws_s3_bucket.b`, `file=main.tf`, `line=1`.
- [ ] Write failing test `rules::tests::dg001_public_s3_bucket_grant` — `grant { uri = "http://acs.amazonaws.com/groups/global/AllUsers" }` → DG001.
- [ ] Write failing test `rules::tests::dg002_public_rds` — `aws_db_instance` with `publicly_accessible = true` → DG002 High.
- [ ] Write failing test `rules::tests::dg003_ssh_ingress_zero` — `aws_security_group` ingress `from_port=22 to_port=22 protocol=tcp cidr_blocks=["0.0.0.0/0"]` → DG003 Critical.
- [ ] Write failing test `rules::tests::dg004_rdp_ingress_zero` — same with port 3389 → DG004 Critical.
- [ ] Write failing test `rules::tests::dg005_iam_wildcard_action_resource` — IAM statement `Allow`, `Action=["*"]`, `Resource=["*"]` → DG005 Critical.
- [ ] Write failing test `rules::tests::dg008_unencrypted_ebs` — `aws_ebs_volume` no `encrypted` → DG008 Medium.
- [ ] Write failing test `rules::tests::dg009_unencrypted_rds` — `aws_db_instance` no `storage_encrypted` → DG009 Medium.
- [ ] Write failing test `rules::tests::dg010_public_s3_acl_resource` — `aws_s3_bucket_acl` with `acl=public-read` → DG010 High.
- [ ] Write failing test `rules::tests::dg011_open_egress` — `aws_security_group` egress `cidr_blocks=["0.0.0.0/0"] protocol=tcp` → DG011 Medium.
- [ ] Write failing test `rules::tests::dg012_secrets_in_userdata` — `aws_instance` `user_data` contains `password=secret123` → DG012 Critical.
- [ ] Write failing test `rules::tests::dg016_iam_action_star_resource_scoped` — `Allow`, `Action=["*"]`, `Resource=["arn:aws:s3:::bucket"]` → DG016 High.
- [ ] Write failing test `rules::tests::dg017_unencrypted_s3_bucket` — `aws_s3_bucket` no `server_side_encryption_configuration` → DG017 Medium.
- [ ] Write failing test `rules::tests::dg018_rds_public_flag` — duplicate of DG002 but distinct rule ID → DG018 High.
- [ ] Write failing test `rules::tests::findings_sorted_by_rule_id_then_file_then_line` — multiple findings unsorted input → output sorted by `(rule_id, file, line, resource)`.
- [ ] Implement `rules.rs` Terraform/IAM evaluators: pattern-match `ResourceBlock.resource_type` and `attributes`; for IAM iterate statements; use `AttributeValue` helpers (`as_str`, `as_bool`, `as_list`, `get_nested`); each rule appends `Finding` with correct `rule_id`, `severity`, `message` (template with resource address), `remediation` from catalog; final `sort_by` on tuple.
- [ ] Run `cargo test -p driftguard-scanner rules::tests` — all 16 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/rules.rs services/scanner-rs/src/lib.rs` — commit "step2: task5 rules part1 terraform iam".

---

## Task 6 — Rules Part 2: Dockerfile Rules (DG006, DG007, DG013–DG015) + Catalog Completeness

**Files:**
- Modify: `services/scanner-rs/src/rules.rs`
- Test: `services/scanner-rs/src/rules.rs` (inline)

**Interfaces:**
- Consumes: `dockerfile::DockerInstruction`
- Produces: `pub fn evaluate_dockerfile(instructions: &[DockerInstruction], file: &str) -> Vec<Finding>`

**Steps:**
- [ ] Write failing test `rules::tests::dg006_docker_user_root` — `USER root` or `USER 0` or no `USER` before `CMD` → DG006 High (if no USER at all, flag at first RUN/CMD line).
- [ ] Write failing test `rules::tests::dg007_docker_add_secrets` — `ADD id_rsa /root/.ssh/` or `ADD .env /app/` or `ADD secret.txt /` → DG007 High.
- [ ] Write failing test `rules::tests::dg013_secrets_in_env` — `ENV PASSWORD=secret` or `ENV API_KEY=abc123` → DG013 High.
- [ ] Write failing test `rules::tests::dg014_latest_image_tag` — `FROM ubuntu:latest` or `FROM nginx` (no tag) → DG014 Medium.
- [ ] Write failing test `rules::tests::dg015_privileged_patterns` — `USER root` followed by `RUN apt-get install -y pkg && rm -rf /var/lib/apt/lists/*` without later `USER nonroot` → DG015 Medium.
- [ ] Write failing test `rules::tests::docker_findings_sorted` — multiple Docker findings sorted by `(rule_id, file, line)`.
- [ ] Write failing test `rules::tests::all_18_rule_ids_present` — `RULE_IDS.len() == 18` and all `DG###` format.
- [ ] Implement Docker evaluators in `rules.rs`: track state (seen `USER`, current user); regex for secret patterns in `ADD` src / `ENV` value; `FROM` parsing for tag; `RUN` heuristic for privileged pattern (root user + package install + no cleanup + no later USER drop).
- [ ] Run `cargo test -p driftguard-scanner rules::tests` — all 23 tests pass (16 + 7 new).
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/rules.rs` — commit "step2: task6 rules part2 docker + catalog completeness".

---

## Task 7 — Hand-Rolled Graph + Shortest Blast Paths + Determinism Tests

**Files:**
- Create: `services/scanner-rs/src/graph.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `mod graph;`)
- Test: `services/scanner-rs/src/graph.rs` (inline)

**Interfaces:**
- Consumes: `model::Resource`, `model::ResourceAddress`, `hcl::ResourceBlock`, `model::Finding` (exposure rules), `rules::RULE_IDS`
- Produces: `pub fn build_graph(resources: &[ResourceBlock], findings: &[Finding]) -> GraphData`, `pub fn shortest_blast_paths(graph: &GraphData) -> Vec<BlastPath>`

**Steps:**
- [ ] Write failing test `graph::tests::node_created_per_resource` — 3 resources → 3 nodes with correct `id`, `address`, `resource_type`.
- [ ] Write failing test `graph::tests::edge_sg_ref` — `aws_instance` with `security_group_ids = ["sg-123", "aws_security_group.web.id"]` → edges from instance to SG nodes (by address match).
- [ ] Write failing test `graph::tests::edge_subnet_ref` — `aws_instance` `subnet_id = "aws_subnet.public.id"` → edge instance → subnet.
- [ ] Write failing test `graph::tests::edge_iam_instance_profile` — `aws_instance` `iam_instance_profile = "aws_iam_instance_profile.prof.name"` → edge instance → IAM profile.
- [ ] Write failing test `graph::tests::edge_vpc_containment` — resources with `vpc_id` referencing same `aws_vpc` → containment edges VPC → resource.
- [ ] Write failing test `graph::tests::edge_arn_string_match` — `aws_iam_role_policy` `policy = "arn:aws:iam::123:policy/MyPolicy"` matches `aws_iam_policy` ARN → edge.
- [ ] Write failing test `graph::tests::dangling_refs_omitted_not_errors` — reference to non-existent address → no edge, no error.
- [ ] Write failing test `graph::tests::blast_origin_from_exposure_findings` — findings with `rule_id` in `{DG001,DG002,DG003,DG004,DG005,DG010,DG012,DG016,DG018}` (exposure rules) → origin nodes = their resources.
- [ ] Write failing test `graph::tests::shortest_blast_paths_bfs` — graph: origin A → B → C, A → D → C; paths from A: A→B→C (len 2), A→D→C (len 2) — both returned, sorted by `(origin, target, length)`.
- [ ] Write failing test `graph::tests::shortest_blast_paths_unreachable_omitted` — origin E isolated → no paths for E.
- [ ] Write failing test `graph::tests::deterministic_sorted_output` — same input run twice → identical `GraphData` (nodes sorted by `id`, edges by `(from,to)`, paths by `(origin,target,length)`).
- [ ] Write failing test `graph::tests::empty_resources_empty_graph` — `build_graph(&[], &[])` → empty nodes/edges/paths.
- [ ] Implement `graph.rs`: `NodeId = ResourceAddress`; `build_graph` creates node map; for each resource, inspect attributes for known ref keys (`security_group_ids`, `vpc_id`, `subnet_id`, `iam_instance_profile`, `role_arn`, `policy_arn`, `source_security_group_id`, `destination_security_group_id`); resolve to node IDs via address map; add `EdgeKind::Ref`; VPC containment: collect resources by `vpc_id`, add `EdgeKind::Containment` from VPC node to each; `shortest_blast_paths`: for each origin, BFS to all reachable, record shortest hop path (parent map), reconstruct path; collect all `(origin, target, path)`; sort by `(origin, target, path.len())`; return `BlastPath { origin, target, hops: path, length: path.len() - 1 }`.
- [ ] Run `cargo test -p driftguard-scanner graph::tests` — all 12 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/graph.rs services/scanner-rs/src/lib.rs` — commit "step2: task7 graph blast radius + determinism".

---

## Task 8 — CLI `scan` Wiring + End-to-End Determinism Test

**Files:**
- Modify: `services/scanner-rs/src/main.rs` (implement `Scan` command with `path` arg, JSON output)
- Modify: `services/scanner-rs/src/pipeline.rs` (implement real `scan_path`)
- Modify: `services/scanner-rs/src/lib.rs` (re-export `pipeline::scan_path`)
- Test: `services/scanner-rs/tests/integration_scan.rs` (new file, `#[test]`)

**Interfaces:**
- Consumes: `hcl::parse_hcl`, `dockerfile::parse_dockerfile`, `iam::parse_iam_policy`, `rules::evaluate_terraform`, `rules::evaluate_dockerfile`, `rules::evaluate_iam`, `graph::build_graph`, `graph::shortest_blast_paths`
- Produces: `pipeline::scan_path(path: &Path) -> Result<ScanResult, ScanError>` (full impl), CLI `driftguard scan <PATH> [--json]`

**Steps:**
- [ ] Write failing test `pipeline::tests::scan_mixed_fixture_dir` — create temp dir with `main.tf` (public S3), `Dockerfile` (USER root), `policy.json` (wildcard IAM) → `scan_path` returns 3 findings (DG001, DG006, DG005), graph with 3+ nodes, paths sorted.
- [ ] Write failing test `pipeline::tests::scan_nonexistent_path_returns_io_error` — `scan_path(Path::new("/nonexistent"))` → `Err(ScanError::Io)`.
- [ ] Write failing test `pipeline::tests::scan_file_not_dir` — pass a file path → scans that single file by extension.
- [ ] Write failing test `integration_scan::tests::cli_scan_json_output` — run `driftguard scan fixtures/mixed --json` via `std::process::Command`; parse stdout as `ScanResult`; assert findings count=3, rule IDs present, `graph.shortest_blast_paths` sorted.
- [ ] Write failing test `integration_scan::tests::cli_scan_human_summary` — run without `--json`; stdout contains "3 findings", "CRITICAL: 1", "HIGH: 1", "MEDIUM: 1" (adjust to actual severities).
- [ ] Write failing test `integration_scan::tests::cli_scan_deterministic` — run CLI twice on same fixture; stdout JSON byte-equal.
- [ ] Implement `pipeline::scan_path`: walk `path` (if dir: `walkdir`; if file: single); for each file, match extension (`.tf`/`.tfvars` → `parse_hcl`, `Dockerfile`/`dockerfile` → `parse_dockerfile`, `.json` → `parse_iam_policy`); collect all `ResourceBlock`/`DockerInstruction`/`IamStatement`; run evaluators; aggregate findings; `build_graph`; `shortest_blast_paths`; return `ScanResult { findings: sorted_findings, graph }`.
- [ ] Implement `main.rs`: `Scan` subcommand with `#[arg(value_name = "PATH")] path: PathBuf`, `#[arg(long)] json: bool`; call `scan_path`; if `json` print `serde_json::to_string_pretty(&result).unwrap()`; else print human summary (counts by severity, top 5 findings, graph node/edge/path counts).
- [ ] Run `cargo test -p driftguard-scanner pipeline::tests integration_scan::tests` — all 6 tests pass.
- [ ] Run `cargo test -p driftguard-scanner` — all tests (60+) pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/main.rs services/scanner-rs/src/pipeline.rs services/scanner-rs/src/lib.rs services/scanner-rs/tests/integration_scan.rs` — commit "step2: task8 cli scan wiring + e2e determinism".

---

## Task 9 — Full Gate + README Update

**Files:**
- Modify: `services/scanner-rs/README.md` (update with Step 2 usage, rule catalog table, example CLI output)
- Modify: `services/scanner-rs/Cargo.toml` (verify deps, add `proptest = "1.2"` dev-dependency)
- Test: none new (run full suite)

**Interfaces:**
- Consumes: all prior tasks
- Produces: green gates, updated docs

**Steps:**
- [ ] Add `proptest = "1.2"` to `[dev-dependencies]` in `Cargo.toml`.
- [ ] Run `cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml` — passes.
- [ ] Run `cargo clippy --manifest-path services/scanner-rs/Cargo.toml -- -D warnings` — passes (no warnings).
- [ ] Run `cargo test --manifest-path services/scanner-rs/Cargo.toml` — all tests pass (target ≥12 tests required; ~71 enumerated above).
- [ ] Update `README.md`: add "## Usage" with `driftguard scan ./iac --json`; "## Rule Catalog" table (abridged from plan); "## Output" showing `ScanResult` JSON schema; "## Blast Radius" explaining `shortest_blast_paths`.
- [ ] Verify `crate_version()` test still passes.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/Cargo.toml services/scanner-rs/README.md` — commit "step2: task9 full gate + readme".

---

**Total Tests Enumerated:** ~71 (Task1:4, Task2:11, Task3:7, Task4:8, Task5:16, Task6:7, Task7:12, Task8:6; property tests count as 2 each in `cargo test` output). Gates enforce `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` — all must pass for Step 2 completion.