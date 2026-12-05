//! DriftGuard scanner crate.
//!
//! DriftGuard is an infrastructure blast-radius analyzer. This crate parses
//! Terraform `.tf` files, `Dockerfile`s, and IAM policy JSON, applies a
//! deterministic rules engine to the parsed resources, builds an adjacency
//! graph describing how a change propagates, and exports the findings as
//! SARIF for downstream tooling.
//!
//! Planned module layout (landed in later steps):
//!
//! - `api`    — Axum HTTP API (`/health`, `/v1/scan`, `/v1/graph`, `/v1/sarif`),
//!   implemented in Step 3.
//! - parsers — Terraform / Dockerfile / IAM JSON parsing (Step 2).
//! - rules   — deterministic drift rules (Step 2).
//! - graph   — adjacency graph of resource relationships (Step 2).
//! - sarif   — SARIF 2.1.0 report export (Step 2).
//!
//! This Step 1 scaffold intentionally contains no parsing, rules, graph, or
//! API logic; it only establishes the crate, binary, and dependency set.

pub mod api;
pub mod dockerfile;
pub mod graph;
pub mod hcl;
pub mod iam;
pub mod model;
pub mod pipeline;
pub mod rules;
pub mod sarif;

/// Returns the crate version, as declared by `CARGO_PKG_VERSION` at compile time.
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_version_matches_cargo_package_version() {
        assert_eq!(crate_version(), "0.1.0");
    }
}
