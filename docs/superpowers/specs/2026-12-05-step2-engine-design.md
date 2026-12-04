# Step 2 — Rust Parser & Blast-Radius Engine — Design (short)

**Date:** 2026-12-05 · **Author:** worker-drift-guard (orchestrator-side design record)
**Implements:** `STEPS.md` Step 2 — "Implement HCL/Dockerfile/IAM parsers, rule catalog (>=12 rules), graph shortest-path blast radius, and >=12 unit/property tests (`cargo test`)."
**Spec:** `SPEC.md` §1 (scanner-rs responsibilities) — orchestrator-approved project design.

## Intent

Step 2 turns the `driftguard-scanner` scaffold into the deterministic analysis core: parse Terraform `.tf`, `Dockerfile`, and IAM policy JSON; evaluate a stable catalog of >=12 security/blast-radius rules; and build an adjacency graph with `nodes`, `edges`, and `shortest_blast_paths`. Steps 3-4 consume this core unchanged: SARIF export maps `Finding` directly to SARIF results, and the benchmark harness needs sub-second, reproducible scans.

## Goals / Non-goals / Anti-goals

- Goals: deterministic (sorted, stable-ordered) findings; typed parsers producing a common resource model; rule catalog with stable `DG###` IDs; blast-radius graph with precise `shortest_blast_paths` semantics; >=12 unit/property tests; SARIF-ready `Finding` (rule id, severity, message, resource, file/line, remediation).
- Non-goals: SARIF export, HTTP API, EPSS scoring, UI (Steps 3/5/6).
- Anti-goals: network calls; nondeterministic ordering; panics on arbitrary/malformed input (property tests must show graceful errors); breaking the existing clap CLI or `crate_version()` test.

## Constraints (verbatim from project rules)

- Rust edition 2021, `rustc`/`cargo` 1.100.1; gates: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` — all must pass.
- NVIDIA-only subagents; disjoint worktree scopes; orchestrator owns all git operations.
- No new external services or network dependencies in the scan path.

## My calls (proposals the orchestrator can correct)

1. **HCL parsing — spike `hcl-rs` first, fall back to a Terraform-subset parser.** `hcl-rs` gives full HCL2 (heredocs, expressions, interpolation) with a dependency cost and API-drift risk; a hand-rolled subset parser (`resource`/`data`/`variable` blocks, nested attribute values) is deterministic, dependency-free, and sufficient for the rule catalog, but must tolerate expressions gracefully (treat as opaque strings, never panic). Decision rule: implement the subset parser behind a `HclDocument`/`ResourceBlock` interface so swapping in `hcl-rs` later is contained; the coder agent spikes `hcl-rs` in Task 2 and keeps it only if it resolves cleanly on crates.io for rustc 1.100 AND simplifies the tests. Property test: arbitrary/malformed `.tf` strings never panic and always return a typed result or `ScanError`.
2. **Graph — hand-rolled BFS/Dijkstra, no `petgraph`.** The graph is tiny (tens of nodes), must be deterministic and sorted, and `shortest_blast_paths` needs a precise, testable definition; a 100-line module beats a dependency. Edges derive from explicit references (`security_group_ids`, `subnet_id`, `iam_instance_profile`, role/policy ARN strings, VPC containment). Entry (blast-origin) nodes = resources matched by exposure rules (public S3/RDS, `0.0.0.0/0` ingress, wildcard IAM). Paths are shortest hop-count chains, output sorted by (origin, target, length) for stability.
3. **Rule catalog — >=12 `DG###` IDs**, covering the spec's named rules (public S3/RDS, `0.0.0.0/0` SSH/RDP ingress, IAM `*:*` wildcard, Docker `USER root` / `ADD` secrets, unencrypted EBS/RDS) plus judged-value additions (public-ACL S3, open egress, secrets in `user_data`/`ENV`, `:latest` image tags, `--privileged`-equivalent Dockerfile patterns, IAM `Resource: *` with `Action: *` split into separate severities, unencrypted S3, RDS public flag). Full enumeration with trigger conditions/severities lands in the implementation plan.
4. **Structure — one module per responsibility**: `model.rs` (Finding/Severity/ScanResult/ScanError), `hcl.rs`, `dockerfile.rs`, `iam.rs`, `rules.rs` (+ `rules/` split if it grows), `graph.rs`, `pipeline.rs` (orchestrates parse -> findings -> graph -> result). `api.rs` stays a stub until Step 3.
5. **CLI** — `driftguard scan <path>` prints deterministic JSON (serde) plus a human summary; `--version` behavior from the scaffold stays.

## What's left to the builder

Exact signatures, test names/assertions, and task ordering: the implementation plan (`docs/superpowers/plans/2026-12-05-step2-rust-engine.md`, drafted by the `planner` subagent from this design + SPEC.md).