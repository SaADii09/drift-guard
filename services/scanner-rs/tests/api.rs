//! Integration tests for the DriftGuard Axum API ([`driftguard_scanner::api`]).
//!
//! Every request is driven through [`tower::ServiceExt::oneshot`] against a
//! fresh [`driftguard_scanner::api::app`] router — no socket is ever bound.
//! Fixture directories are created with [`tempfile`] and removed on drop.

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use axum::Router;
use driftguard_scanner::api;
use driftguard_scanner::model::GraphData;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::task::{Context, Poll};
use tempfile::{tempdir, TempDir};
use tower::Service;

/// Sort key of one finding in a response body:
/// `(rule_id, file, line, resource)` — the scanner's documented total order.
type FindingKey = (String, String, u64, String);

/// Drive one request through the router without binding a socket.
///
/// Hand-rolled `oneshot`: the dev-dependency is declared as `tower = "0.4"`
/// without the `util` feature (which gates `ServiceExt::oneshot`), so the
/// request goes through [`Service::poll_ready`] + [`Service::call`] — the
/// same `tower-service` 0.3 trait the Axum `Router` implements.
async fn oneshot(mut router: Router, request: Request<Body>) -> Response {
    match <Router as Service<Request>>::poll_ready(
        &mut router,
        &mut Context::from_waker(std::task::Waker::noop()),
    ) {
        Poll::Ready(Ok(())) => {}
        other => panic!("router poll_ready must be ready: {other:?}"),
    }
    <Router as Service<Request>>::call(&mut router, request)
        .await
        .expect("router must always respond")
}

/// Send a request to a fresh [`api::app`] router and return the response.
///
/// When `body` is given it is sent with `content-type: application/json`.
async fn request(method: Method, uri: &str, body: Option<Vec<u8>>) -> Response {
    let builder = Request::builder().method(method).uri(uri);
    let request = match body {
        Some(bytes) => builder
            .header("content-type", "application/json")
            .body(Body::from(bytes))
            .expect("request must build"),
        None => builder.body(Body::empty()).expect("request must build"),
    };
    oneshot(api::app(), request).await
}

/// Read a response body as raw bytes.
async fn body_bytes(response: Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body must be readable")
        .to_vec()
}

/// Read a response body and parse it as JSON.
async fn body_json(response: Response) -> Value {
    let bytes = body_bytes(response).await;
    serde_json::from_slice(&bytes).expect("response body must be JSON")
}

/// Write the canonical public-bucket fixture (`DG001`) into `dir`.
///
/// The bare bucket also carries no server-side encryption configuration, so
/// the scanner reports the same pair the pipeline does for a bare public
/// bucket: `DG001` (public ACL) followed by `DG017` (no SSE configuration).
fn write_public_bucket(dir: &TempDir) {
    std::fs::write(
        dir.path().join("main.tf"),
        "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
    )
    .expect("fixture must write");
}

/// Rule IDs of every finding in the response body, in output order.
fn rule_ids(body: &Value) -> Vec<&str> {
    body["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .map(|finding| {
            finding["rule_id"]
                .as_str()
                .expect("rule_id must be a string")
        })
        .collect()
}

/// Sort keys of every finding in the response body.
fn finding_keys(body: &Value) -> Vec<FindingKey> {
    body["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .map(|finding| {
            (
                finding["rule_id"].as_str().expect("rule_id").to_string(),
                finding["file"].as_str().unwrap_or_default().to_string(),
                finding["line"].as_u64().unwrap_or(0),
                finding["resource"].as_str().expect("resource").to_string(),
            )
        })
        .collect()
}

/// Assert the findings in `body` are sorted by
/// `(rule_id, file, line, resource)`.
fn assert_sorted_findings(body: &Value) {
    let keys = finding_keys(body);
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        keys, sorted,
        "findings must be sorted by (rule_id, file, line, resource)"
    );
}

#[tokio::test]
async fn health_returns_ok() {
    let response = request(Method::GET, "/health", None).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "driftguard-scanner");
    assert_eq!(body["version"], driftguard_scanner::crate_version());
}

#[tokio::test]
async fn scan_single_path_returns_findings() {
    let dir = tempdir().expect("temp dir must be created");
    write_public_bucket(&dir);

    let response = request(
        Method::POST,
        "/v1/scan",
        Some(serde_json::to_vec(&json!({ "path": dir.path() })).expect("payload must serialize")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    // DG001 (public ACL) sorts first; DG017 (no SSE configuration) also
    // fires on this bare bucket — exactly the pair the pipeline reports for
    // the same fixture (see `pipeline::tests::scan_file_not_dir`).
    assert_eq!(
        rule_ids(&body),
        vec!["DG001", "DG017"],
        "expected the scanner's findings for a public bucket, sorted"
    );
    assert_eq!(rule_ids(&body)[0], "DG001");
    assert_sorted_findings(&body);

    // Graph: one node for the bucket, no edges (nothing references it), so
    // no blast paths either.
    let nodes = body["graph"]["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 1, "one node per scanned resource");
    assert_eq!(nodes[0]["id"], "aws_s3_bucket.b");
    assert_eq!(
        body["graph"]["edges"]
            .as_array()
            .expect("edges array")
            .len(),
        0
    );
}

#[tokio::test]
async fn scan_multiple_paths_array() {
    let dir_one = tempdir().expect("temp dir one must be created");
    write_public_bucket(&dir_one);

    let dir_two = tempdir().expect("temp dir two must be created");
    std::fs::write(
        dir_two.path().join("Dockerfile"),
        "FROM ubuntu:20.04\nUSER root\n",
    )
    .expect("fixture must write");

    let response = request(
        Method::POST,
        "/v1/scan",
        Some(
            serde_json::to_vec(&json!({
                "paths": [dir_one.path(), dir_two.path()],
            }))
            .expect("payload must serialize"),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    // Findings from both directories merged and sorted globally: DG001 and
    // DG017 from dir_one, DG006 (USER root) from dir_two.
    assert_eq!(
        rule_ids(&body),
        vec!["DG001", "DG006", "DG017"],
        "findings from both paths must be merged and globally sorted"
    );
    assert_sorted_findings(&body);

    // The merged graph keeps the per-path graphs: dir_two's Dockerfile
    // contributes no Terraform nodes, so the union still holds exactly
    // dir_one's bucket node.
    let nodes = body["graph"]["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 1, "nodes from both paths must be unioned");
    assert_eq!(nodes[0]["id"], "aws_s3_bucket.b");
}

#[tokio::test]
async fn scan_missing_path_returns_400() {
    // Neither `path` nor `paths`, and an empty `paths` array: both are
    // unusable request bodies and must yield `bad_request`.
    for payload in [json!({}), json!({ "paths": [] })] {
        let response = request(
            Method::POST,
            "/v1/scan",
            Some(serde_json::to_vec(&payload).expect("payload must serialize")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = body_json(response).await;
        assert_eq!(body["error"], "bad_request");
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|detail| !detail.is_empty()),
            "error detail must be a non-empty string"
        );
    }
}

#[tokio::test]
async fn scan_nonexistent_path_returns_404() {
    let dir = tempdir().expect("temp dir must be created");
    let missing = dir.path().join("does-not-exist");

    let response = request(
        Method::POST,
        "/v1/scan",
        Some(serde_json::to_vec(&json!({ "path": missing })).expect("payload must serialize")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let body = body_json(response).await;
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn scan_malformed_json_returns_400() {
    let response = request(Method::POST, "/v1/scan", Some(b"not json".to_vec())).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body = body_json(response).await;
    assert_eq!(body["error"], "bad_request");
}

#[tokio::test]
async fn scan_deterministic() {
    let dir = tempdir().expect("temp dir must be created");
    write_public_bucket(&dir);
    let payload = serde_json::to_vec(&json!({ "path": dir.path() })).expect("payload");

    let first = request(Method::POST, "/v1/scan", Some(payload.clone())).await;
    let second = request(Method::POST, "/v1/scan", Some(payload.clone())).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);

    assert_eq!(
        body_bytes(first).await,
        body_bytes(second).await,
        "two identical scans must return byte-equal response bodies"
    );
}

/// Write the graph fixture into `dir`: an instance referencing a security
/// group that exposes SSH to the world. The reference produces one `Ref`
/// edge between the two nodes, and the DG003 exposure finding on
/// `aws_security_group.web` makes it a blast-radius origin with a
/// non-empty `shortest_blast_paths` list.
fn write_instance_sg(dir: &TempDir) {
    std::fs::write(
        dir.path().join("main.tf"),
        r#"resource "aws_instance" "app" {
  ami                = "ami-1"
  security_group_ids = ["aws_security_group.web.id"]
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"#,
    )
    .expect("fixture must write");
}

/// Write the clean fixture into `dir`: a private bucket with a
/// server-side encryption configuration and no public flags — a scan
/// over it must yield zero findings.
fn write_clean_bucket(dir: &TempDir) {
    std::fs::write(
        dir.path().join("main.tf"),
        r#"resource "aws_s3_bucket" "b" {
  acl = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}
"#,
    )
    .expect("fixture must write");
}

/// Percent-encode a filesystem path for use as a single URI query value.
///
/// The `http` crate rejects raw `\` and other reserved bytes in a request
/// target, and axum's `Query` extractor percent-decodes values back, so
/// every byte outside the RFC 3986 unreserved set is `%XX`-encoded here.
fn encode_query_path(path: &std::path::Path) -> String {
    let mut encoded = String::new();
    for byte in path.to_string_lossy().as_bytes() {
        match byte {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(*byte));
            }
            other => {
                write!(encoded, "%{other:02X}").expect("write to String cannot fail");
            }
        }
    }
    encoded
}

/// Assert `response` carries the three permissive CORS headers, with the
/// wildcard origin value.
fn assert_cors_headers(response: &Response) {
    let headers = response.headers();
    let origin = headers
        .get("access-control-allow-origin")
        .expect("every response must carry access-control-allow-origin");
    assert_eq!(origin, "*", "origin must be the permissive wildcard");
    assert!(
        headers.contains_key("access-control-allow-methods"),
        "every response must carry access-control-allow-methods"
    );
    assert!(
        headers.contains_key("access-control-allow-headers"),
        "every response must carry access-control-allow-headers"
    );
}

#[tokio::test]
async fn graph_endpoint_returns_graphdata() {
    let dir = tempdir().expect("temp dir must be created");
    write_instance_sg(&dir);

    let response = request(
        Method::GET,
        &format!("/v1/graph?path={}", encode_query_path(dir.path())),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    let graph: GraphData =
        serde_json::from_value(body).expect("response body must deserialize as GraphData");

    assert!(
        graph.nodes.len() >= 2,
        "two resources must yield two nodes, got {:?}",
        graph.nodes
    );
    assert!(graph.nodes.iter().any(|node| node.id == "aws_instance.app"));
    assert!(graph
        .nodes
        .iter()
        .any(|node| node.id == "aws_security_group.web"));
    assert!(
        !graph.edges.is_empty(),
        "the security group reference must produce an edge, got {:?}",
        graph.edges
    );

    // The DG003 exposure finding on `aws_security_group.web` is a blast
    // origin: its paths are non-empty and sorted by
    // `(origin, target, length, hops)`.
    assert!(
        !graph.shortest_blast_paths.is_empty(),
        "the DG003 origin must produce blast paths, got {:?}",
        graph.shortest_blast_paths
    );
    let keys: Vec<(String, String, usize, Vec<String>)> = graph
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
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        keys, sorted,
        "blast paths must be sorted by (origin, target, length, hops)"
    );
}

#[tokio::test]
async fn graph_missing_path_returns_400() {
    let response = request(Method::GET, "/v1/graph", None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body = body_json(response).await;
    assert_eq!(body["error"], "bad_request");
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "error detail must be a non-empty string"
    );
}

#[tokio::test]
async fn graph_nonexistent_path_returns_404() {
    let dir = tempdir().expect("temp dir must be created");
    let missing = dir.path().join("does-not-exist");

    let response = request(
        Method::GET,
        &format!("/v1/graph?path={}", encode_query_path(&missing)),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let body = body_json(response).await;
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn sarif_endpoint_returns_valid_sarif() {
    let dir = tempdir().expect("temp dir must be created");
    write_public_bucket(&dir);

    let response = request(
        Method::GET,
        &format!("/v1/sarif?path={}", encode_query_path(dir.path())),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    assert_eq!(
        body["$schema"],
        json!("https://json.schemastore.org/sarif-2.1.0.json")
    );
    assert_eq!(body["version"], json!("2.1.0"));
    assert_eq!(
        body["runs"][0]["tool"]["driver"]["name"],
        json!("DriftGuard")
    );

    // The bare public bucket yields the documented DG001 + DG017 pair (see
    // `scan_single_path_returns_findings`), so the SARIF report must carry
    // at least one result, every result must identify its rule and level,
    // and the order must preserve the findings' deterministic sort.
    let results = body["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert!(
        !results.is_empty(),
        "expected at least one SARIF result, got {results:?}"
    );
    for result in results {
        let rule_id = result["ruleId"].as_str().expect("ruleId must be a string");
        assert!(
            rule_id == "DG001" || rule_id == "DG017",
            "unexpected ruleId {rule_id}"
        );
        assert!(
            result["level"].as_str().is_some(),
            "every result must carry a level"
        );
    }
    let ids: Vec<&str> = results
        .iter()
        .map(|result| result["ruleId"].as_str().expect("ruleId"))
        .collect();
    assert_eq!(
        ids,
        vec!["DG001", "DG017"],
        "SARIF results preserve the findings' sort order"
    );
}

#[tokio::test]
async fn sarif_clean_scan_returns_pass_result() {
    let dir = tempdir().expect("temp dir must be created");
    write_clean_bucket(&dir);

    let response = request(
        Method::GET,
        &format!("/v1/sarif?path={}", encode_query_path(dir.path())),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = body_json(response).await;
    let results = body["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert_eq!(
        results.len(),
        1,
        "a clean scan must emit exactly one synthetic pass result"
    );
    assert_eq!(results[0]["kind"], json!("pass"));
}

#[tokio::test]
async fn sarif_missing_path_returns_400() {
    let response = request(Method::GET, "/v1/sarif", None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body = body_json(response).await;
    assert_eq!(body["error"], "bad_request");
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "error detail must be a non-empty string"
    );
}

#[tokio::test]
async fn cors_headers_on_all_responses() {
    let dir = tempdir().expect("temp dir must be created");
    let missing = dir.path().join("does-not-exist");

    // One response per outcome class: 200 (health), 400 (missing `path`
    // query parameter), 404 (nonexistent scan target).
    let cases = [
        ("/health".to_string(), StatusCode::OK),
        ("/v1/graph".to_string(), StatusCode::BAD_REQUEST),
        (
            format!("/v1/graph?path={}", encode_query_path(&missing)),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (uri, expected) in cases {
        let response = request(Method::GET, &uri, None).await;
        assert_eq!(response.status(), expected, "unexpected status for {uri}");
        assert_cors_headers(&response);
    }
}

#[tokio::test]
async fn options_preflight_returns_204() {
    let response = request(Method::OPTIONS, "/v1/scan", None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_cors_headers(&response);
}
