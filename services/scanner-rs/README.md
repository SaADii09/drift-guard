# DriftGuard Scanner (`driftguard`)

Rust analysis core of DriftGuard: parses Terraform `.tf`, `Dockerfile`, and AWS IAM
policy JSON, evaluates a deterministic security & blast-radius rule catalog, and builds
an adjacency graph with shortest blast paths from publicly exposed resources.

Deterministic by design: sorted findings, sorted graph nodes/edges/paths, stable rule
ordering — scans are reproducible and benchmark-comparable (Step 4).

## Layout

| Module | Responsibility |
|---|---|
| `model.rs` | `Finding`, `Severity`, `ScanResult`, `ScanError`, `GraphData`/`Node`/`Edge`/`BlastPath` (SARIF-ready finding shape) |
| `hcl.rs` | Hand-rolled Terraform-subset HCL parser (no external HCL crate). Expressions/interpolation → `Opaque`; malformed input → `ScanError::Parse`; never panics (property-tested) |
| `dockerfile.rs` | Dockerfile instruction parser: continuations, comments, canonical UPPERCASE instructions, 1-based lines, UTF-8 boundary via `parse_dockerfile_bytes` |
| `iam.rs` | IAM policy JSON parser (serde): `Action`/`Resource`/`NotAction`/`NotResource` normalized string-or-array → `Vec<String>`; conditions preserved as `serde_json::Value` |
| `rules.rs` | Rule catalog + evaluators: `evaluate_terraform`, `evaluate_iam`, `evaluate_dockerfile`, `RULE_IDS` |
| `graph.rs` | Hand-rolled adjacency graph (no petgraph): reference edges (`security_group_ids`, `subnet_id`, `iam_instance_profile`, ARN name matches), VPC containment edges, `shortest_blast_paths` via multi-predecessor BFS from exposure-rule origins |
| `pipeline.rs` | `scan_path`: recursive deterministic file walk, extension/keyword dispatch, evaluators, graph build, sorted `ScanResult` |
| `api.rs` | Axum HTTP API: `/health`, `POST /v1/scan`, `GET /v1/graph`, `GET /v1/sarif` (hand-rolled CORS, scans via `spawn_blocking`) |
| `sarif.rs` | SARIF 2.1.0 conversion: `to_sarif(result, tool_name) -> serde_json::Value` (18 rule descriptors, severity→level mapping, pass-result on clean scans) |
| `main.rs` | CLI: `driftguard scan <PATH> [--json]`, `driftguard sarif <PATH>`, `driftguard serve [--port 8190]` |

## Usage

```bash
# deterministic JSON (machine-readable)
driftguard scan ./iac --json

# human summary (severity counts + findings + graph stats)
driftguard scan ./iac

# scan a single file
driftguard scan main.tf --json

# SARIF 2.1.0 export to stdout
driftguard sarif ./iac

# HTTP API on 127.0.0.1:8190 (override with DRIFTGUARD_PORT)
driftguard serve
driftguard serve --port 8190

driftguard --version
```

Backend port: `8190` (project-isolated).

## HTTP API

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | `{"status":"ok","service":"driftguard-scanner","version":"0.1.0"}` |
| `/v1/scan` | POST | Body `{"path":"..."}` or `{"paths":["...","..."]}` → merged `ScanResult` JSON (findings sorted, graphs unioned) |
| `/v1/graph?path=...` | GET | `GraphData` JSON (nodes, edges, `shortest_blast_paths`) |
| `/v1/sarif?path=...` | GET | SARIF 2.1.0 JSON (driver with 18 rule descriptors + results) |

Error responses: `{"error":"<code>","detail":"..."}` with `400 bad_request`
(malformed body / missing path), `404 not_found` (nonexistent path),
`500 internal`. CORS headers (`Access-Control-Allow-Origin: *` +
`GET,POST,OPTIONS` + `Content-Type`) on every response; `OPTIONS` → 204.

```bash
curl http://127.0.0.1:8190/health
curl -X POST http://127.0.0.1:8190/v1/scan -H 'Content-Type: application/json' \
  -d '{"path":"tests/fixtures/mixed"}'
curl "http://127.0.0.1:8190/v1/graph?path=tests/fixtures/mixed"
curl "http://127.0.0.1:8190/v1/sarif?path=tests/fixtures/mixed"
```

## SARIF Export

```rust
let result = scan_path(Path::new("./iac"))?;
let sarif = driftguard_scanner::sarif::to_sarif(&result, "DriftGuard");
```

- Schema: `https://json.schemastore.org/sarif-2.1.0.json`, `version "2.1.0"`.
- `runs[0].tool.driver.rules[]` — one descriptor per `RULE_IDS` entry (18), in catalog order.
- `runs[0].columnKind: "utf16CodeUnits"` — run-level (SARIF 2.1.0 places
  `columnKind` on the run, not on `artifactLocation`).
- `runs[0].results[]` — one per finding, in the engine's deterministic sort order;
  `ruleId`/`ruleIndex`, `level` (Critical/High → `error`, Medium → `warning`,
  Low → `note`), `message.text`, `artifactLocation.uri` (forward slashes) +
  `region.startLine` when known.
- Clean scan → one synthetic `kind: "pass"` result (GitHub Code Scanning expects
  at least one result).

## Rule Catalog (18 rules)

| ID | Rule | Language | Severity |
|---|---|---|---|
| DG001 | Public S3 bucket (`public-read`/`public-read-write` ACL or AllUsers grant) | tf | High |
| DG002 | Public RDS instance (`publicly_accessible = true`) | tf | High |
| DG003 | SSH ingress open to `0.0.0.0/0` | tf | Critical |
| DG004 | RDP ingress open to `0.0.0.0/0` | tf | Critical |
| DG005 | IAM wildcard action **and** resource (`*`/`*`) | iam | Critical |
| DG006 | Docker `USER root` (explicit or implicit — no USER at all) | dockerfile | High |
| DG007 | `ADD` of secret-looking files (`*secret*`, `id_rsa`, `*.pem`, `.env`, ...) | dockerfile | High |
| DG008 | Unencrypted EBS volume / instance block device | tf | Medium |
| DG009 | Unencrypted RDS instance (no `storage_encrypted`) | tf | Medium |
| DG010 | Public `aws_s3_bucket_acl` | tf | High |
| DG011 | Open egress to `0.0.0.0/0` (protocol ≠ all-traffic) | tf | Medium |
| DG012 | Secrets in `user_data` (`password`/`token`/`api_key`/...) | tf | Critical |
| DG013 | Secrets in Dockerfile `ENV` | dockerfile | High |
| DG014 | `FROM :latest` or untagged image | dockerfile | Medium |
| DG015 | Privileged Dockerfile pattern (root user installs packages, privileges never dropped) | dockerfile | Medium |
| DG016 | IAM action `*` with scoped resource | iam | High |
| DG017 | S3 bucket without server-side encryption config | tf | Medium |
| DG018 | RDS publicly-accessible flag (distinct ID from DG002 for catalog completeness) | tf | High |

Findings carry `rule_id`, `severity`, `message`, `resource`, `file`, `line`
(where the parser provides them), and `remediation`.

## Output

`ScanResult` JSON:

```json
{
  "findings": [
    {
      "rule_id": "DG003",
      "severity": "Critical",
      "message": "...",
      "resource": "aws_security_group.web",
      "file": "main.tf",
      "line": 12,
      "remediation": "Restrict to specific CIDR or security group reference"
    }
  ],
  "graph": {
    "nodes": [{ "id": "aws_security_group.web", "address": "aws_security_group.web", "resource_type": "aws_security_group" }],
    "edges": [{ "from": "aws_instance.web", "to": "aws_security_group.web", "kind": "Ref" }],
    "shortest_blast_paths": [
      { "origin": "aws_security_group.web", "target": "aws_instance.web", "hops": ["aws_security_group.web", "aws_instance.web"], "length": 1 }
    ]
  }
}
```

## Blast Radius

- **Origins** = resources matched by exposure rules
  (`DG001, DG002, DG003, DG004, DG005, DG010, DG012, DG016, DG018`).
- **Edges** = explicit references (security groups, subnets, IAM instance profiles,
  ARN name matches) plus VPC containment; dangling references are omitted, never errors.
- **`shortest_blast_paths`** = shortest hop-count chains from each origin, all shortest
  paths emitted (diamonds included), sorted by `(origin, target, length)`.

## Tests & Gates

```bash
cargo test --manifest-path services/scanner-rs/Cargo.toml     # 85 tests (82 unit + 3 integration E2E)
cargo fmt --check --manifest-path services/scanner-rs/Cargo.toml
cargo clippy --manifest-path services/scanner-rs/Cargo.toml --all-targets -- -D warnings
```

Property tests (`proptest`) prove the HCL parser never panics on arbitrary or
non-UTF-8-ish input; integration tests prove `driftguard scan` is byte-deterministic.