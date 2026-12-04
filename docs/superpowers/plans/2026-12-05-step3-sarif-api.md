# Step 3 — SARIF Exporter & Axum API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add SARIF 2.1.0 output conversion, a production Axum HTTP API (`/health`, `/v1/scan`, `/v1/graph`, `/v1/sarif`), a `serve` CLI subcommand binding 127.0.0.1:8190, and comprehensive integration tests — all behind strict `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` gates.

**Architecture:** Two new public entry points added to the existing `driftguard-scanner` crate: (1) `sarif::to_sarif(result: &ScanResult, tool_name: &str) -> serde_json::Value` producing a fully compliant SARIF 2.1.0 JSON value with `runs[0].tool.driver` rule descriptors (one per `RULE_IDS` entry) and `runs[0].results[]` mapping each `Finding` to a SARIF result; (2) `api::app() -> axum::Router` exposing four endpoints with typed request/response, error JSON bodies, and permissive CORS (hand-rolled 3-header response to avoid a dependency). The `main.rs` CLI gains a `Serve` subcommand that binds the router on `127.0.0.1:8190` (override via `DRIFTGUARD_PORT`). Existing `scan` CLI remains unchanged. Module layout: add `pub mod sarif;` to `lib.rs`; `api.rs` already declared.

**Tech Stack:** Rust 1.100, edition 2021. Dependencies (existing, kept): `tokio@1` (full), `axum@0.8`, `serde@1` (derive), `serde_json@1`, `thiserror@2`, `clap@4` (derive), `tracing@0.1`, `tracing-subscriber@0.3`. New: `tower@0.4` for `ServiceExt::oneshot` in tests (dev-only), `tempfile@3` for temp dirs in tests (dev-only). No network calls in tests; all integration tests use `axum::body::Body` + `tower::ServiceExt::oneshot` (no real bind). SARIF schema URL pinned to `https://json.schemastore.org/sarif-2.1.0.json`.

**Spec:** `SPEC.md` §1 (scanner-rs responsibilities) + `STEPS.md` Step 3 + orchestrator design calls (binding unless SPEC contradicts) + `docs/superpowers/plans/2026-12-05-step2-rust-engine.md` (format reference).

## Global Constraints

- Deterministic sorted output: all `Vec` results sorted by stable keys (rule ID, file path, line, resource address, origin/target/length for paths). SARIF `runs[0].results[]` must preserve the `Finding` sort order.
- Rule catalog = 18 rules with stable `DG###` IDs (from `RULE_IDS`). SARIF `driver.rules[]` must have exactly 18 descriptors in the same order.
- Severity → SARIF `level` mapping: Critical/High → `"error"`, Medium → `"warning"`, Low → `"note"`. Documented and tested.
- Artifact URIs: forward slashes only, relative to scan root when possible; absolute paths normalized to forward slashes. `columnKind: "utf16CodeUnits"` on each `artifactLocation` (per SARIF 2.1.0 recommendation for UTF-16 code unit columns).
- Clean scan (0 findings) → SARIF `result.kind = "pass"` for a single synthetic result. Implementation: when `findings.is_empty()`, emit one `result` with `kind: "pass"`, `ruleIndex: 0` (first rule), empty `locations`. Justification: GitHub Code Scanning expects at least one result; a pass result signals "clean".
- `originalUriBaseIds` optional — skip (not needed for single-root scans).
- API errors → HTTP status + JSON body `{"error": "...", "detail": "..."}`. `/v1/scan` accepts `{"path": "..."}` OR `{"paths": ["..."]}` (array tolerated).
- `serve` subcommand: bind `127.0.0.1:8190`; `DRIFTGUARD_PORT` env override; graceful shutdown on SIGTERM (tokio signal).
- Gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (existing ~85 + new ~28 = ~113 total). No network calls in tests.

## Rule Catalog (reference from Step 2, for SARIF rule descriptor metadata)

| ID | Rule Name | Severity | SARIF Level |
|----|-----------|----------|-------------|
| DG001 | Public S3 Bucket | HIGH | error |
| DG002 | Public RDS Instance | HIGH | error |
| DG003 | SSH Ingress 0.0.0.0/0 | CRITICAL | error |
| DG004 | RDP Ingress 0.0.0.0/0 | CRITICAL | error |
| DG005 | IAM Wildcard Action Resource | CRITICAL | error |
| DG006 | Docker USER root | HIGH | error |
| DG007 | Docker ADD Secrets | HIGH | error |
| DG008 | Unencrypted EBS Volume | MEDIUM | warning |
| DG009 | Unencrypted RDS Instance | MEDIUM | warning |
| DG010 | Public ACL S3 Bucket | HIGH | error |
| DG011 | Open Egress 0.0.0.0/0 | MEDIUM | warning |
| DG012 | Secrets in user_data | CRITICAL | error |
| DG013 | Secrets in ENV | HIGH | error |
| DG014 | Latest Image Tag | MEDIUM | warning |
| DG015 | Privileged Dockerfile Patterns | MEDIUM | warning |
| DG016 | IAM Resource Star Action Star Split | HIGH | error |
| DG017 | Unencrypted S3 Bucket | MEDIUM | warning |
| DG018 | RDS Publicly Accessible Flag | HIGH | error |

## Review Focus

1. **SARIF 2.1.0 compliance** — schema URL, version, driver metadata, rule descriptors (shortDescription/fullDescription from catalog), level mapping, artifactLocation.uri forward-slashed, region.startLine present when line is Some, columnKind=utf16CodeUnits.
2. **Determinism** — SARIF results array order = `Finding` sort order; serialize twice → byte-equal.
3. **API error handling** — 400 for malformed JSON / missing path, 404 for nonexistent scan path, 500 for internal errors; all return `{"error","detail"}`.
4. **CORS** — hand-rolled headers: `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET,POST,OPTIONS`, `Access-Control-Allow-Headers: Content-Type`. No `tower-http` dependency.
5. **Integration tests** — `oneshot` testing (no bind), temp fixture dirs, `/health` 200, `POST /v1/scan` returns sorted findings, `GET /v1/graph` returns `GraphData`, `GET /v1/sarif` returns valid SARIF with results, error paths 400/404.
6. **Serve smoke** — documented manual check: `cargo run -- serve`, curl `/health`, Ctrl-C; CI gate uses `oneshot` only.

---

## Task 1 — SARIF Conversion Module + Unit Tests

**Files:**
- Create: `services/scanner-rs/src/sarif.rs`
- Modify: `services/scanner-rs/src/lib.rs` (add `pub mod sarif;`)
- Test: `services/scanner-rs/src/sarif.rs` (inline `#[cfg(test)]`)

**Interfaces:**
- Consumes: `model::Finding`, `model::Severity`, `model::ScanResult`, `rules::RULE_IDS`
- Produces: `pub fn to_sarif(result: &ScanResult, tool_name: &str) -> serde_json::Value` (using `serde_json::Value` for flexibility — avoids mirroring entire SARIF spec)

**Steps:**
- [ ] Write failing test `sarif::tests::sarif_schema_and_version` — call `to_sarif(&empty_result, "DriftGuard")`; assert `value["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"`, `value["version"] == "2.1.0"`.
- [ ] Write failing test `sarif::tests::driver_metadata_complete` — assert `runs[0].tool.driver` has `name="DriftGuard"`, `version = crate_version()`, `informationUri = "https://github.com/saadii09/drift-guard"`, `rules.len() == 18`, each rule has `id="DG###"`, `shortDescription.text`, `fullDescription.text`, `defaultConfiguration.level` matching severity mapping.
- [ ] Write failing test `sarif::tests::severity_to_level_mapping` — for each `Severity` variant, create a `Finding` and assert SARIF `level`: Critical→"error", High→"error", Medium→"warning", Low→"note".
- [ ] Write failing test `sarif::tests::finding_to_result_mapping` — single finding with `file="main.tf"`, `line=Some(42)` → `results[0]` has `ruleId`, `ruleIndex` (index in `RULE_IDS`), `level`, `message.text`, `locations[0].physicalLocation.artifactLocation.uri = "main.tf"` (forward slashes), `region.startLine = 42`, `columnKind = "utf16CodeUnits"`.
- [ ] Write failing test `sarif::tests::finding_without_line_omits_region` — `line=None` → `artifactLocation` has no `region` (or region without `startLine`).
- [ ] Write failing test `sarif::tests::file_uri_forward_slashed` — `file = Some("path\\to\\file.tf")` (Windows backslashes) → `uri = "path/to/file.tf"`.
- [ ] Write failing test `sarif::tests::clean_scan_emits_pass_result` — `ScanResult::default()` → `results.len() == 1`, `results[0].kind == "pass"`, `ruleIndex = 0`, empty `locations`.
- [ ] Write failing test `sarif::tests::results_preserve_finding_sort_order` — multiple findings unsorted input → SARIF `results[]` order matches `Finding` sort order (`rule_id, file, line, resource`).
- [ ] Write failing test `sarif::tests::deterministic_serialization` — `to_sarif` called twice on same input → `serde_json::to_vec` byte-equal.
- [ ] Implement `sarif.rs`:
  - `pub fn to_sarif(result: &ScanResult, tool_name: &str) -> serde_json::Value`
  - Build `driver.rules` by iterating `RULE_IDS`; for each, look up severity from a static map (mirroring `rules.rs` remediation constants); `shortDescription` = one-line summary, `fullDescription` = remediation text; `defaultConfiguration.level` from severity mapping.
  - Build `results`: for each `finding` in `result.findings`, create SARIF result object. `ruleIndex` = `RULE_IDS.iter().position(|id| *id == finding.rule_id).unwrap_or(0)`. `locations` array: if `finding.file.is_some()`, push `physicalLocation` with `artifactLocation.uri` (normalized forward slashes), `region.startLine` if `finding.line.is_some()`, `columnKind: "utf16CodeUnits"`. `message.text = finding.message`. `kind = "fail"`.
  - If `result.findings.is_empty()`, push one `pass` result with `ruleIndex: 0`, empty `locations`.
  - Return assembled `json!({ "$schema": ..., "version": "2.1.0", "runs": [{ "tool": { "driver": {...} }, "results": ... }] })`.
- [ ] Run `cargo test -p driftguard-scanner sarif::tests` — all 9 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/sarif.rs services/scanner-rs/src/lib.rs` — commit "step3: task1 sarif conversion + unit tests".

---

## Task 2 — Axum Router Skeleton + /health + /v1/scan + Integration Tests

**Files:**
- Modify: `services/scanner-rs/src/api.rs` (replace stub with real router)
- Create: `services/scanner-rs/tests/api.rs` (integration tests using `oneshot`)
- Test: `services/scanner-rs/tests/api.rs`

**Interfaces:**
- Consumes: `pipeline::scan_path`, `model::ScanResult`, `model::ScanError`
- Produces: `pub fn app() -> axum::Router` with routes:
  - `GET /health` → `200 OK` + `{"status":"ok","service":"driftguard-scanner","version":"0.1.0"}`
  - `POST /v1/scan` → body `{"path": "..."}` or `{"paths": ["..."]}` → `200` + `ScanResult` JSON; `400` for malformed/missing path; `404` for nonexistent path; `500` for internal errors.
  - Error response: `{"error": "bad_request|not_found|internal", "detail": "..."}`

**Steps:**
- [ ] Write failing test `health_returns_ok` — `oneshot(app(), GET /health)` → status 200, JSON body matches expected shape with correct version.
- [ ] Write failing test `scan_single_path_returns_findings` — create temp dir with `main.tf` (public S3, DG001); `oneshot(app(), POST /v1/scan, json!({"path": temp_dir}))` → 200, `findings.len() == 1`, `findings[0].rule_id == "DG001"`, findings sorted.
- [ ] Write failing test `scan_multiple_paths_array` — `{"paths": [dir1, dir2]}` → merges findings from both, sorted globally.
- [ ] Write failing test `scan_missing_path_returns_400` — `POST /v1/scan {}` → 400, `error="bad_request"`.
- [ ] Write failing test `scan_nonexistent_path_returns_404` — `POST /v1/scan {"path": "/nonexistent"}` → 404, `error="not_found"`.
- [ ] Write failing test `scan_malformed_json_returns_400` — `POST /v1/scan "not json"` → 400.
- [ ] Write failing test `scan_deterministic` — two `oneshot` calls with same input → byte-equal JSON response bodies.
- [ ] Implement `api.rs`:
  - Request structs: `ScanRequest { path: Option<String>, paths: Option<Vec<String>> }` (deserialize both, coalesce).
  - Error type: `ApiError { error: String, detail: String }` with `IntoResponse` mapping to status codes.
  - `app()` builds `Router::new().route("/health", get(health)).route("/v1/scan", post(scan))`.
  - `health` handler returns `Json(serde_json::json!({...}))`.
  - `scan` handler: validate request → collect paths → for each path call `scan_path` (aggregate findings + graphs: merge findings globally sorted, merge graphs union nodes/edges, recompute blast paths from merged findings).
  - Add permissive CORS via a `tower::Layer` that adds 3 headers to every response (hand-rolled, no `tower-http`): `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET,POST,OPTIONS`, `Access-Control-Allow-Headers: Content-Type`. Also handle `OPTIONS` preflight for all routes (return 204 with headers).
- [ ] Run `cargo test -p driftguard-scanner` filtered to the api integration tests — all 7 tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/api.rs services/scanner-rs/tests/api.rs` — commit "step3: task2 api router health scan + integration tests".

---

## Task 3 — /v1/graph + /v1/sarif Endpoints + Error Handling + CORS

**Files:**
- Modify: `services/scanner-rs/src/api.rs` (add routes)
- Modify: `services/scanner-rs/tests/api.rs` (add tests)

**Interfaces:**
- `GET /v1/graph?path=...` → `200` + `GraphData` JSON; `400` if `path` missing; `404` if path not found.
- `GET /v1/sarif?path=...` → `200` + SARIF JSON (`to_sarif`); same error codes.
- Query param `path` required; single path only (no array).

**Steps:**
- [ ] Write failing test `graph_endpoint_returns_graphdata` — `oneshot(app(), GET /v1/graph?path=temp_dir)` → 200, JSON parses as `GraphData`, `nodes.len() >= 1`, `shortest_blast_paths` sorted.
- [ ] Write failing test `graph_missing_path_returns_400` — `GET /v1/graph` → 400.
- [ ] Write failing test `graph_nonexistent_path_returns_404` — `GET /v1/graph?path=/nonexistent` → 404.
- [ ] Write failing test `sarif_endpoint_returns_valid_sarif` — `oneshot(app(), GET /v1/sarif?path=temp_dir)` → 200, JSON has `$schema`, `version`, `runs[0].results` with findings, `results` sorted.
- [ ] Write failing test `sarif_clean_scan_returns_pass_result` — temp dir with clean resources → SARIF `results[0].kind == "pass"`.
- [ ] Write failing test `sarif_missing_path_returns_400` — `GET /v1/sarif` → 400.
- [ ] Write failing test `cors_headers_on_all_responses` — every response (200, 400, 404) includes the 3 CORS headers; `OPTIONS /v1/scan` returns 204 with headers.
- [ ] Implement `graph` and `sarif` handlers in `api.rs`:
  - Extract `path` query param (required).
  - Call `scan_path` → on Ok: `graph` returns `Json(result.graph)`, `sarif` returns `Json(to_sarif(&result, "DriftGuard"))`.
  - Error mapping: `ScanError::Io` with kind NotFound → 404; other `Io` → 500; `Parse` → 500; `Utf8` → 500.
- [ ] Run the api integration tests — all 15 tests pass (7 previous + 8 new).
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/api.rs services/scanner-rs/tests/api.rs` — commit "step3: task3 graph sarif endpoints cors".

---

## Task 4 — CLI `serve` Subcommand + Smoke Test + Sarif CLI

**Files:**
- Modify: `services/scanner-rs/src/main.rs` (add `Serve` variant, implement `serve` async fn; implement `Sarif` variant with path arg)
- Test: documented manual smoke check (no automated bind test in CI)

**Interfaces:**
- CLI: `driftguard serve [--port PORT]` (env `DRIFTGUARD_PORT` override, default 8190)
- CLI: `driftguard sarif <PATH>` — prints SARIF JSON to stdout
- Binds `127.0.0.1:<port>`, serves `api::app()`, graceful shutdown on SIGTERM/SIGINT.

**Steps:**
- [ ] Write failing test `serve_subcommand_exists` — parse `["serve"]` via `Cli::try_parse_from`, assert `command == Some(Command::Serve { port: None })`.
- [ ] Write failing test `serve_port_flag_parsed` — `["serve", "--port", "9999"]` → `port == Some(9999)`.
- [ ] Write failing test `sarif_subcommand_exists` — parse `["sarif", "tests/fixtures/mixed"]` → `Command::Sarif { path }`.
- [ ] Write failing test `sarif_subcommand_prints_sarif_json` — run binary via `Command::new` with `sarif` arg, assert stdout parses as SARIF with `$schema`, `version`, `runs`.
- [ ] Implement `Command::Serve { #[arg(long, env = "DRIFTGUARD_PORT")] port: Option<u16> }` in `main.rs`.
- [ ] Implement `Command::Sarif { #[arg(value_name = "PATH")] path: PathBuf }` in `main.rs`.
- [ ] Implement `async fn serve(port: u16) -> Result<(), std::io::Error>`:
  - `let app = api::app();`
  - `let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));`
  - `let listener = tokio::net::TcpListener::bind(addr).await?;`
  - `axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await`
  - `shutdown_signal()` = `tokio::signal::ctrl_c()` (Unix: also `tokio::signal::unix::signal(SignalKind::terminate())`).
- [ ] Implement `Command::Sarif` match arm: call `pipeline::scan_path(&path)`, then `print_json(&to_sarif(&result, "DriftGuard"))` (reuse `print_json` helper).
- [ ] Wire `Command::Serve` and `Command::Sarif` in `main()` match arms.
- [ ] Documented manual smoke check (run locally, not in CI):
  - `cargo run -- serve` (binds 8190)
  - `curl http://127.0.0.1:8190/health` → `{"status":"ok",...}`
  - `curl -X POST http://127.0.0.1:8190/v1/scan -H "Content-Type: application/json" -d '{"path":"tests/fixtures/mixed"}'` → findings
  - `curl "http://127.0.0.1:8190/v1/sarif?path=tests/fixtures/mixed"` → SARIF
  - Ctrl-C → graceful shutdown
- [ ] Run `cargo test -p driftguard-scanner main::tests` — 4 tests pass.
- [ ] Run `cargo test -p driftguard-scanner` — all tests pass.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/src/main.rs` — commit "step3: task4 serve sarif cli wiring".

---

## Task 5 — Full Gate + README Update

**Files:**
- Modify: `services/scanner-rs/README.md` (add Step 3 usage: API endpoints, SARIF export, `serve` command, example `curl` calls)
- Modify: `services/scanner-rs/Cargo.toml` (add `tower = "0.4"`, `tempfile = "3"` to `[dev-dependencies]`)
- Test: none new (run full suite)

**Interfaces:**
- Consumes: all prior tasks
- Produces: green gates, updated docs

**Steps:**
- [ ] Add `tower = "0.4"` and `tempfile = "3"` to `[dev-dependencies]` in `Cargo.toml`. (ORCHESTRATOR ADAPTATION: added centrally on main before Task 1 dispatch so parallel tasks don't collide on Cargo.toml.)
- [ ] Run `cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml` — passes.
- [ ] Run `cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings` — passes (no warnings).
- [ ] Run `cargo test --manifest-path services/scanner-rs/Cargo.toml` — all tests pass (target: existing ~85 + new ~28 = ~113 total).
- [ ] Update `README.md`:
  - "## HTTP API" with endpoint table (`/health`, `POST /v1/scan`, `GET /v1/graph`, `GET /v1/sarif`), request/response examples.
  - "## SARIF Export" showing `to_sarif` usage and `driftguard sarif <PATH>` CLI.
  - "## Serve Command" with `driftguard serve [--port 8190]` and `DRIFTGUARD_PORT` env.
  - Example `curl` calls for each endpoint.
- [ ] Verify `crate_version()` test still passes.
- [ ] Staging/commit performed by orchestrator: `git add services/scanner-rs/Cargo.toml services/scanner-rs/README.md services/scanner-rs/src/main.rs` — commit "step3: task5 full gate + readme + sarif cli".

---

## Test Enumeration Summary

| Task | Test Count | Test Names |
|------|------------|------------|
| Existing (Step 2) | 85 | model (3), pipeline (4), hcl (11), dockerfile (7), iam (8), rules (23), graph (12), pipeline integration (4), CLI integration (3) |
| Task 1 (sarif.rs) | 9 | sarif_schema_and_version, driver_metadata_complete, severity_to_level_mapping, finding_to_result_mapping, finding_without_line_omits_region, file_uri_forward_slashed, clean_scan_emits_pass_result, results_preserve_finding_sort_order, deterministic_serialization |
| Task 2 (api: health + scan) | 7 | health_returns_ok, scan_single_path_returns_findings, scan_multiple_paths_array, scan_missing_path_returns_400, scan_nonexistent_path_returns_404, scan_malformed_json_returns_400, scan_deterministic |
| Task 3 (api: graph + sarif + CORS) | 8 | graph_endpoint_returns_graphdata, graph_missing_path_returns_400, graph_nonexistent_path_returns_404, sarif_endpoint_returns_valid_sarif, sarif_clean_scan_returns_pass_result, sarif_missing_path_returns_400, cors_headers_on_all_responses, options_preflight_returns_204 |
| Task 4 (serve + sarif CLI) | 4 | serve_subcommand_exists, serve_port_flag_parsed, sarif_subcommand_exists, sarif_subcommand_prints_sarif_json |
| **Total New** | **28** | |
| **Grand Total** | **~113** | (85 existing + 28 new) |

---

## Exact Signatures Reference

```rust
// sarif.rs
pub fn to_sarif(result: &ScanResult, tool_name: &str) -> serde_json::Value;

// api.rs
pub fn app() -> axum::Router;

#[derive(Deserialize)]
struct ScanRequest { path: Option<String>, paths: Option<Vec<String>> }

#[derive(Serialize)]
struct ApiError { error: String, detail: String }

// main.rs
#[derive(Subcommand)]
enum Command {
    Scan { path: PathBuf, json: bool },
    Graph { path: PathBuf },
    Sarif { path: PathBuf },
    Serve { port: Option<u16> },
}

async fn serve(port: u16) -> Result<(), std::io::Error>;
async fn shutdown_signal();
```

---

## Gate Commands (run in order, all must pass)

1. `cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml`
2. `cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings`
3. `cargo test --manifest-path services/scanner-rs/Cargo.toml` (expect ~113 tests)