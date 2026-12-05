//! Axum HTTP API for the DriftGuard scanner.
//!
//! [`app`] builds the router that the `serve` CLI subcommand binds:
//!
//! - `GET  /health`  → liveness payload with the crate version.
//! - `POST /v1/scan` → scan one path (`{"path": "..."}`) or several paths
//!   (`{"paths": ["...", "..."]}`) and return the merged [`ScanResult`].
//! - `GET  /v1/graph` → scan the required `path` query parameter and return
//!   its blast-radius [`GraphData`].
//! - `GET  /v1/sarif` → scan the required `path` query parameter and return
//!   a SARIF 2.1.0 report ([`to_sarif`]).
//!
//! Every response carries hand-rolled permissive CORS headers (no
//! `tower-http` dependency), and `OPTIONS` requests are answered with
//! `204 No Content` directly by the CORS middleware, which covers preflight
//! for every route.
//!
//! # Error mapping
//!
//! Handler failures map to `{"error": "<code>", "detail": "..."}` bodies:
//!
//! - `400 bad_request` — malformed JSON body, neither `path` nor a
//!   non-empty `paths` array, or a missing `path` query parameter on the
//!   `GET /v1/graph` / `GET /v1/sarif` endpoints.
//! - `404 not_found` — the scan target does not exist
//!   ([`ScanError::Io`] with [`std::io::ErrorKind::NotFound`]).
//! - `500 internal` — any other scanning failure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use axum::body::Bytes;
use axum::extract::{Query, Request};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{BlastPath, Edge, EdgeKind, Finding, GraphData, Node, ScanError, ScanResult};
use crate::pipeline;
use crate::sarif::to_sarif;

/// Build the DriftGuard scanner API router.
///
/// Routes:
///
/// - `GET /health`
/// - `POST /v1/scan`
/// - `GET /v1/graph` — required `path` query parameter; returns the scan's
///   [`GraphData`].
/// - `GET /v1/sarif` — required `path` query parameter; returns a SARIF
///   2.1.0 report via [`to_sarif`].
///
/// The outer CORS layer covers every response (including fallbacks) and
/// answers `OPTIONS` preflight with `204`.
pub fn app() -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/scan", post(scan))
        .route("/v1/graph", get(graph))
        .route("/v1/sarif", get(sarif))
        .layer(middleware::from_fn(cors))
}

/// `GET /health` — liveness payload with the crate version.
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "driftguard-scanner",
        "version": crate::crate_version(),
    }))
}

/// Body of `POST /v1/scan`: a single `path` or an array of `paths`. Both
/// fields are accepted and coalesced into one target list when both are
/// present.
#[derive(Debug, Deserialize)]
struct ScanRequest {
    path: Option<String>,
    paths: Option<Vec<String>>,
}

impl ScanRequest {
    /// Coalesced scan targets; empty when neither field is usable.
    fn paths(self) -> Vec<String> {
        let mut paths = Vec::new();
        if let Some(path) = self.path {
            paths.push(path);
        }
        if let Some(mut extra) = self.paths {
            paths.append(&mut extra);
        }
        paths
    }
}

/// `POST /v1/scan` — scan one or more paths and return the merged result.
async fn scan(body: Bytes) -> Result<Json<ScanResult>, ApiError> {
    let request: ScanRequest = serde_json::from_slice(&body)
        .map_err(|err| ApiError::bad_request(format!("malformed JSON body: {err}")))?;

    let paths = request.paths();
    if paths.is_empty() {
        return Err(ApiError::bad_request(
            "request must include \"path\" or a non-empty \"paths\" array",
        ));
    }

    // `pipeline::scan_path` does blocking filesystem work; keep it off the
    // async reactor threads.
    let scanned = tokio::task::spawn_blocking(move || scan_paths(&paths))
        .await
        .map_err(|join_err| ApiError::internal(format!("scan task failed: {join_err}")))?
        .map_err(ApiError::from)?;

    Ok(Json(scanned))
}

/// Single required `path` query parameter for `GET /v1/graph` and
/// `GET /v1/sarif`. `path` is `Option<String>` so a missing parameter is
/// reported as a JSON `bad_request` error (with a non-empty `detail`)
/// rather than an extractor rejection with a non-JSON body.
#[derive(Debug, Deserialize)]
struct PathQuery {
    path: Option<String>,
}

/// `GET /v1/graph` — scan the required `path` query parameter and return
/// its blast-radius [`GraphData`].
async fn graph(Query(query): Query<PathQuery>) -> Result<Json<GraphData>, ApiError> {
    let path = query
        .path
        .ok_or_else(|| ApiError::bad_request("missing required query parameter \"path\""))?;
    let result = scan_one(path).await?;
    Ok(Json(result.graph))
}

/// `GET /v1/sarif` — scan the required `path` query parameter and return a
/// SARIF 2.1.0 report via [`to_sarif`].
async fn sarif(Query(query): Query<PathQuery>) -> Result<Json<Value>, ApiError> {
    let path = query
        .path
        .ok_or_else(|| ApiError::bad_request("missing required query parameter \"path\""))?;
    let result = scan_one(path).await?;
    Ok(Json(to_sarif(&result, "DriftGuard")))
}

/// Run [`pipeline::scan_path`] off the async reactor threads and map its
/// errors to [`ApiError`] (`not_found` when the target does not exist,
/// `internal` otherwise).
async fn scan_one(path: String) -> Result<ScanResult, ApiError> {
    tokio::task::spawn_blocking(move || pipeline::scan_path(Path::new(&path)))
        .await
        .map_err(|join_err| ApiError::internal(format!("scan task failed: {join_err}")))?
        .map_err(ApiError::from)
}

/// Scan every requested path and merge the per-path results. A single path
/// is returned as-is; several paths are merged by [`merge_results`].
fn scan_paths(paths: &[String]) -> Result<ScanResult, ScanError> {
    if paths.len() == 1 {
        return pipeline::scan_path(Path::new(&paths[0]));
    }
    let mut results = Vec::with_capacity(paths.len());
    for path in paths {
        results.push(pipeline::scan_path(Path::new(path))?);
    }
    Ok(merge_results(results))
}

/// Merge the per-path scan results of a multi-path `/v1/scan` request.
///
/// Findings from every result are concatenated and re-sorted by
/// `(rule_id, file, line, resource)` — the scanner's total order — so the
/// merged list is deterministic regardless of the order the paths were
/// scanned in.
///
/// # Graph merging (documented choice)
///
/// [`crate::graph::build_graph`] derives the graph from the raw parsed
/// `ResourceBlock`s, which are not retained in a [`ScanResult`]. The merged
/// graph is therefore built by unioning the per-path [`GraphData`]s instead
/// of rebuilding from merged inputs:
///
/// - `nodes` are deduplicated by `id` and sorted by `id`;
/// - `edges` are deduplicated by `(from, to, kind)` and sorted;
/// - `shortest_blast_paths` is the union of the per-path paths, deduplicated
///   by `(origin, target, hops)` and sorted by the same keys.
///
/// Blast paths are deliberately *not* recomputed across the merged graph: a
/// shortest hop through the union could combine edges that never coexisted
/// in any single scanned root, so the stored per-path paths are the honest
/// answer.
fn merge_results(results: Vec<ScanResult>) -> ScanResult {
    let mut findings: Vec<Finding> = Vec::new();
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    let mut edges: BTreeMap<(String, String, u8), Edge> = BTreeMap::new();
    let mut paths: BTreeSet<(String, String, Vec<String>, usize)> = BTreeSet::new();

    for result in results {
        findings.extend(result.findings);
        for node in result.graph.nodes {
            nodes.entry(node.id.clone()).or_insert(node);
        }
        for edge in result.graph.edges {
            let key = (
                edge.from.clone(),
                edge.to.clone(),
                edge_kind_rank(&edge.kind),
            );
            edges.entry(key).or_insert(edge);
        }
        for path in result.graph.shortest_blast_paths {
            paths.insert((
                path.origin.clone(),
                path.target.clone(),
                path.hops.clone(),
                path.length,
            ));
        }
    }

    sort_findings(&mut findings);

    ScanResult {
        findings,
        graph: GraphData {
            nodes: nodes.into_values().collect(),
            edges: edges.into_values().collect(),
            shortest_blast_paths: paths
                .into_iter()
                .map(|(origin, target, hops, length)| BlastPath {
                    origin,
                    target,
                    hops,
                    length,
                })
                .collect(),
        },
    }
}

/// Sort rank of [`EdgeKind`] variants in merged edge sets; matches the order
/// `crate::graph::build_graph` uses (`Ref` sorts before `Containment`).
fn edge_kind_rank(kind: &EdgeKind) -> u8 {
    match kind {
        EdgeKind::Ref => 0,
        EdgeKind::Containment => 1,
    }
}

/// Sort findings by `(rule_id, file, line, resource)`; missing file/line
/// sort first — the same total order the pipeline applies, so the merged
/// multi-path list stays deterministic.
fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.resource.cmp(&b.resource))
    });
}

/// JSON error body plus HTTP status mapping for API failures.
#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
    detail: String,
}

impl ApiError {
    /// 400 — malformed request body or unusable path set.
    fn bad_request(detail: impl Into<String>) -> Self {
        Self {
            error: "bad_request".to_string(),
            detail: detail.into(),
        }
    }

    /// 404 — the requested scan target does not exist.
    fn not_found(detail: impl Into<String>) -> Self {
        Self {
            error: "not_found".to_string(),
            detail: detail.into(),
        }
    }

    /// 500 — scanning failed for a non-input reason.
    fn internal(detail: impl Into<String>) -> Self {
        Self {
            error: "internal".to_string(),
            detail: detail.into(),
        }
    }

    /// HTTP status matching this error's code.
    fn status(&self) -> StatusCode {
        match self.error.as_str() {
            "bad_request" => StatusCode::BAD_REQUEST,
            "not_found" => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status(), Json(self)).into_response()
    }
}

impl From<ScanError> for ApiError {
    fn from(err: ScanError) -> Self {
        if matches!(&err, ScanError::Io(io) if io.kind() == std::io::ErrorKind::NotFound) {
            ApiError::not_found(err.to_string())
        } else {
            ApiError::internal(err.to_string())
        }
    }
}

/// Permissive CORS headers added to every response (hand-rolled — no
/// `tower-http` dependency).
fn add_cors_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET,POST,OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
}

/// CORS middleware: answers `OPTIONS` preflight on any route with
/// `204 No Content`, and attaches the CORS headers to every other response.
async fn cors(req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        let mut preflight = StatusCode::NO_CONTENT.into_response();
        add_cors_headers(&mut preflight);
        return preflight;
    }
    let mut response = next.run(req).await;
    add_cors_headers(&mut response);
    response
}
