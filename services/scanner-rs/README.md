# DriftGuard Scanner (Rust)

Blast-radius analyzer for infrastructure changes: parses Terraform `.tf`,
`Dockerfile`, and IAM policy JSON, applies deterministic drift rules, builds a
resource adjacency graph, and exports SARIF 2.1.0.

## Layout

- `src/lib.rs` — crate root and version helper (`crate_version()`)
- `src/main.rs` — `driftguard` CLI skeleton (clap)
- `src/api.rs` — Axum HTTP API stub, implemented in Step 3

## Ports

- Backend/API: `8190` (Dockerfile rule checks land here in Step 3)

## Build and test

```bash
cargo check --manifest-path services/scanner-rs/Cargo.toml
cargo test --manifest-path services/scanner-rs/Cargo.toml
```

## Status

Step 1 scaffold only. Parsers, rules, graph, and SARIF export land in Step 2;
the Axum API (`/health`, `/v1/scan`, `/v1/graph`, `/v1/sarif`) lands in Step 3.